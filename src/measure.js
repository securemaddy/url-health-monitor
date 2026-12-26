import { performance } from 'node:perf_hooks';
import { chromium } from 'playwright';
import { SafeEgressProxy } from './egress-proxy.js';
import { normalizeTarget, resolvePublicAddresses } from './url-safety.js';

const MAX_PAGE_REQUESTS = 80;
const NAVIGATION_TIMEOUT_MS = 25_000;

export class AnalysisError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AnalysisError';
    this.code = code;
  }
}

function elapsed(end, start) {
  if (!Number.isFinite(end) || !Number.isFinite(start) || end < start) return null;
  return Math.round(end - start);
}

export function summarizePerformance({ navigation, paints = [], vitals = {}, resources = [] }) {
  const nav = navigation ?? {};
  const phases = {
    dns: elapsed(nav.domainLookupEnd, nav.domainLookupStart),
    tcp: elapsed(nav.connectEnd, nav.connectStart),
    tls: nav.secureConnectionStart > 0 ? elapsed(nav.connectEnd, nav.secureConnectionStart) : null,
    ttfb: elapsed(nav.responseStart, nav.requestStart),
    responseDownload: elapsed(nav.responseEnd, nav.responseStart),
    domInteractive: elapsed(nav.domInteractive, nav.startTime),
    domContentLoaded: elapsed(nav.domContentLoadedEventEnd, nav.startTime),
    load: elapsed(nav.loadEventEnd, nav.startTime),
  };

  const fcpEntry = paints.find((entry) => entry.name === 'first-contentful-paint');
  const safeResources = resources
    .filter((entry) => Number.isFinite(entry.duration) && entry.duration >= 0)
    .map((entry) => {
      let host = 'unknown';
      try {
        host = new URL(entry.name).hostname;
      } catch {
        host = 'unknown';
      }
      return {
        host,
        type: String(entry.initiatorType || 'other').slice(0, 24),
        durationMs: Math.round(entry.duration),
        transferBytes: Number.isFinite(entry.transferSize) ? Math.max(0, Math.round(entry.transferSize)) : 0,
      };
    });
  const reportedResources = safeResources.filter((entry) => entry.transferBytes > 0).length;

  return {
    phases,
    fcp: fcpEntry ? Math.round(fcpEntry.startTime) : null,
    lcp: Number.isFinite(vitals.lcp) && vitals.lcp > 0 ? Math.round(vitals.lcp) : null,
    cls: Number.isFinite(vitals.cls) ? Math.round(vitals.cls * 1000) / 1000 : null,
    resourceCount: safeResources.length,
    resourceTransferBytes: safeResources.reduce((sum, entry) => sum + entry.transferBytes, 0),
    resourceTransferCoverage: safeResources.length === 0 ? 0 : Math.round((reportedResources / safeResources.length) * 100),
    slowResources: safeResources.sort((a, b) => b.durationMs - a.durationMs).slice(0, 8),
  };
}

function getVitalsInitScript() {
  return `(() => {
    const state = { lcp: null, cls: 0 };
    Object.defineProperty(window, '__siteAuditVitals', { value: state });
    if (PerformanceObserver.supportedEntryTypes.includes('largest-contentful-paint')) {
      new PerformanceObserver((list) => {
        const entries = list.getEntries();
        if (entries.length) state.lcp = entries[entries.length - 1].startTime;
      }).observe({ type: 'largest-contentful-paint', buffered: true });
    }
    if (PerformanceObserver.supportedEntryTypes.includes('layout-shift')) {
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          if (!entry.hadRecentInput) state.cls += entry.value;
        }
      }).observe({ type: 'layout-shift', buffered: true });
    }
  })();`;
}

async function withTimeout(promise, timeoutMs, message) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new AnalysisError('analysis_timeout', message)), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export async function analyzeTarget(input) {
  const target = normalizeTarget(input);
  const dnsStarted = performance.now();
  const initialAddresses = await withTimeout(
    resolvePublicAddresses(target.hostname),
    5000,
    'DNS resolution took too long. Try again later.',
  );
  const initialDnsMs = performance.now() - dnsStarted;

  const proxy = new SafeEgressProxy({
    initialHost: target.hostname,
    initialAddresses,
    initialDnsMs,
  });
  const proxyAddress = await proxy.listen();
  let browser;
  const started = performance.now();
  let requestCount = 0;
  let responseStatus = null;
  let mainResponseTiming = null;
  let loadTimedOut = false;
  let analysisTimedOut = false;
  const deadlineTimer = setTimeout(() => {
    analysisTimedOut = true;
    void browser?.close().catch(() => {});
  }, 45_000);

  try {
    const launchOptions = {
      headless: true,
      chromiumSandbox: true,
      timeout: 15_000,
      proxy: { server: proxyAddress, bypass: '<-loopback>' },
      args: [
        '--proxy-bypass-list=<-loopback>',
        '--disable-quic',
        '--dns-prefetch-disable',
        '--disable-background-networking',
        '--disable-component-update',
      ],
    };
    if (process.env.BROWSER_CHANNEL) launchOptions.channel = process.env.BROWSER_CHANNEL;
    browser = await chromium.launch(launchOptions);

    const context = await browser.newContext({
      viewport: { width: 1365, height: 768 },
      deviceScaleFactor: 1,
      acceptDownloads: false,
      serviceWorkers: 'block',
      ignoreHTTPSErrors: false,
      reducedMotion: 'reduce',
    });
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send('Network.enable');
    cdp.on('Network.responseReceived', (event) => {
      if (event.type === 'Document') {
        responseStatus = event.response.status;
        mainResponseTiming = event.response.timing ?? null;
      }
    });
    page.setDefaultTimeout(NAVIGATION_TIMEOUT_MS);
    await page.addInitScript(getVitalsInitScript());
    await page.route('**/*', async (route) => {
      const request = route.request();
      requestCount += 1;
      let requestUrl;
      try {
        requestUrl = new URL(request.url());
      } catch {
        await route.abort('blockedbyclient');
        return;
      }
      if (
        requestCount > MAX_PAGE_REQUESTS
        || !['http:', 'https:'].includes(requestUrl.protocol)
        || !['GET', 'HEAD'].includes(request.method())
        || request.resourceType() === 'websocket'
      ) {
        await route.abort('blockedbyclient');
        return;
      }

      try {
        const headers = await request.allHeaders();
        delete headers.referer;
        delete headers.authorization;
        delete headers['proxy-authorization'];
        await route.continue({ headers });
      } catch {
        await route.abort('blockedbyclient').catch(() => {});
      }
    });
    page.on('popup', (popup) => {
      void popup.close().catch(() => {});
    });

    try {
      await page.goto(target.href, { waitUntil: 'load', timeout: NAVIGATION_TIMEOUT_MS });
    } catch (error) {
      if (error.name === 'TimeoutError' || /Timeout .* exceeded/i.test(error.message)) {
        loadTimedOut = true;
      } else if (error.message.includes('net::ERR_')) {
        throw new AnalysisError('destination_unreachable', 'The website could not be loaded from the analysis region.');
      } else {
        throw error;
      }
    }
    await page.waitForTimeout(750);

    const browserData = await page.evaluate(() => ({
      title: document.title.slice(0, 160),
      finalUrl: location.href,
      navigation: performance.getEntriesByType('navigation')[0]?.toJSON() ?? null,
      paints: performance.getEntriesByType('paint').map(({ name, startTime }) => ({ name, startTime })),
      vitals: { ...window.__siteAuditVitals },
      resources: performance.getEntriesByType('resource').map((entry) => ({
        name: entry.name,
        initiatorType: entry.initiatorType,
        duration: entry.duration,
        transferSize: entry.transferSize,
      })),
    }));
    const summary = summarizePerformance(browserData);
    const finalTarget = new URL(browserData.finalUrl);
    const phases = summary.phases;
    const networkTiming = proxy.hostTimings.get(target.hostname.replace(/^\[|\]$/g, '').toLowerCase());
    if (networkTiming) {
      phases.dns = networkTiming.dnsMs;
      phases.tcp = networkTiming.tcpMs;
    }
    if (
      finalTarget.protocol === 'https:'
      && Number.isFinite(mainResponseTiming?.sslStart)
      && Number.isFinite(mainResponseTiming?.sslEnd)
      && mainResponseTiming.sslEnd > 0
    ) {
      phases.tls = Math.round(mainResponseTiming.sslEnd - mainResponseTiming.sslStart);
    }

    return {
      title: browserData.title,
      host: target.hostname.replace(/^\[|\]$/g, ''),
      statusCode: responseStatus,
      loadTimedOut,
      elapsedMs: Math.round(performance.now() - started),
      requestCount: Math.min(requestCount, MAX_PAGE_REQUESTS),
      networkBytes: proxy.responseBytes,
      phases,
      fcp: summary.fcp,
      lcp: summary.lcp,
      cls: summary.cls,
      resourceCount: summary.resourceCount,
      resourceTransferBytes: summary.resourceTransferBytes,
      resourceTransferCoverage: summary.resourceTransferCoverage,
      slowResources: summary.slowResources,
      measuredAt: new Date().toISOString(),
    };
  } catch (error) {
    if (analysisTimedOut) {
      throw new AnalysisError('analysis_timeout', 'The analysis exceeded its 45 second time budget.');
    }
    if (error instanceof AnalysisError) throw error;
    throw new AnalysisError('analysis_failed', 'The analysis could not be completed. Try again later.');
  } finally {
    clearTimeout(deadlineTimer);
    await browser?.close().catch(() => {});
    await proxy.close().catch(() => {});
  }
}

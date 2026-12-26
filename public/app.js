const form = document.querySelector('#analyze-form');
const input = document.querySelector('#website-url');
const button = document.querySelector('#analyze-button');
const statusMessage = document.querySelector('#status-message');
const reportSection = document.querySelector('#report');

function setText(id, value) {
  document.getElementById(id).textContent = value;
}

function formatDuration(value) {
  if (!Number.isFinite(value)) return '—';
  return value < 1000 ? `${Math.round(value)} ms` : `${(value / 1000).toFixed(2)} s`;
}

function formatBytes(value) {
  if (!Number.isFinite(value) || value <= 0) return '—';
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(2)} MB`;
}

function stateFor(value, good, needsWork) {
  if (!Number.isFinite(value)) return { label: 'Not available', className: 'state-neutral' };
  if (value <= good) return { label: 'Good', className: 'state-good' };
  if (value <= needsWork) return { label: 'Needs improvement', className: 'state-warn' };
  return { label: 'Slow', className: 'state-bad' };
}

function setMetric(valueId, stateId, value, thresholds, formatter = formatDuration) {
  setText(valueId, formatter(value));
  const state = stateFor(value, thresholds[0], thresholds[1]);
  const element = document.getElementById(stateId);
  element.textContent = state.label;
  element.className = `metric-state ${state.className}`;
}

function addRecommendation(list, text, kind = 'tip') {
  const item = document.createElement('li');
  item.className = `recommendation recommendation-${kind}`;
  const marker = document.createElement('span');
  marker.className = 'recommendation-marker';
  marker.setAttribute('aria-hidden', 'true');
  const copy = document.createElement('span');
  copy.textContent = text;
  item.append(marker, copy);
  list.append(item);
}

function recommendationsFor(report) {
  const items = [];
  if (report.statusCode >= 400) {
    items.push(['The main document returned an HTTP error. Check origin health, routing, and edge-cache behavior.', 'alert']);
  }
  if (Number.isFinite(report.phases.ttfb) && report.phases.ttfb > 800) {
    items.push(['TTFB is above 800 ms. Inspect origin queueing, cache-hit ratio, database latency, and server-side work.', 'alert']);
  }
  if (Number.isFinite(report.lcp) && report.lcp > 2500) {
    items.push(['LCP is above the 2.5 s good threshold. Inspect the LCP element, render-blocking assets, and image delivery.', 'alert']);
  }
  if (Number.isFinite(report.cls) && report.cls > 0.1) {
    items.push(['CLS is above the 0.1 good threshold. Reserve space for images, embeds, and late-loading content.', 'alert']);
  }
  if (report.resourceCount > 80) {
    items.push(['The resource cap was reached. Inspect third-party tags and whether the page can ship fewer requests.', 'alert']);
  }
  if (report.networkBytes > 3 * 1024 * 1024) {
    items.push(['More than 3 MB was transferred in this run. Check image formats, compression, and cache policy.', 'tip']);
  }
  if (report.loadTimedOut) {
    items.push(['The page did not finish loading within the 25 s budget; the displayed timings are partial.', 'alert']);
  }
  if (items.length === 0) {
    items.push(['No major issue crossed the report thresholds in this run. Compare with repeated runs before drawing conclusions.', 'tip']);
  }
  return items;
}

function renderResources(report) {
  const body = document.querySelector('#resource-rows');
  body.replaceChildren();
  setText('resource-summary', `${report.resourceCount} page resources · ${formatBytes(report.networkBytes)} observed`);

  if (report.slowResources.length === 0) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 4;
    cell.textContent = 'No resource timing entries were available.';
    row.append(cell);
    body.append(row);
    return;
  }

  for (const resource of report.slowResources) {
    const row = document.createElement('tr');
    for (const value of [
      resource.host,
      resource.type,
      formatDuration(resource.durationMs),
      resource.transferBytes ? formatBytes(resource.transferBytes) : 'Not exposed',
    ]) {
      const cell = document.createElement('td');
      cell.textContent = value;
      row.append(cell);
    }
    body.append(row);
  }
}

function renderReport(report) {
  setText('report-title', report.loadTimedOut ? 'Partial report — page load timed out' : 'Analysis complete');
  setText('report-site', `${report.title || 'Untitled page'} · ${report.host}`);
  setText('http-status', report.statusCode ? `HTTP ${report.statusCode}` : 'HTTP status unavailable');

  setMetric('metric-lcp', 'metric-lcp-state', report.lcp, [2500, 4000]);
  setMetric('metric-fcp', 'metric-fcp-state', report.fcp, [1800, 3000]);
  setMetric('metric-ttfb', 'metric-ttfb-state', report.phases.ttfb, [800, 1800]);
  setText('metric-load', formatDuration(report.phases.load));
  setText('metric-load-state', report.loadTimedOut ? 'Timed out at 25 s' : 'Document and dependent resources');

  setText('vital-lcp', formatDuration(report.lcp));
  const lcpState = stateFor(report.lcp, 2500, 4000);
  document.querySelector('#vital-lcp-state').textContent = lcpState.label;
  document.querySelector('#vital-lcp-state').className = `vital-state ${lcpState.className}`;
  setText('vital-cls', Number.isFinite(report.cls) ? report.cls.toFixed(3) : '—');
  const clsState = stateFor(report.cls, 0.1, 0.25);
  document.querySelector('#vital-cls-state').textContent = clsState.label;
  document.querySelector('#vital-cls-state').className = `vital-state ${clsState.className}`;

  const phaseLabels = [
    ['dns', 'DNS lookup'],
    ['tcp', 'TCP connection'],
    ['tls', 'TLS handshake'],
    ['ttfb', 'Time to first byte'],
    ['responseDownload', 'Response download'],
    ['domInteractive', 'DOM interactive'],
    ['domContentLoaded', 'DOM content loaded'],
    ['load', 'Load event'],
  ];
  const phaseList = document.querySelector('#phase-list');
  phaseList.replaceChildren();
  for (const [key, label] of phaseLabels) {
    const row = document.createElement('div');
    row.className = 'phase-row';
    const name = document.createElement('dt');
    name.textContent = label;
    const value = document.createElement('dd');
    value.textContent = formatDuration(report.phases[key]);
    row.append(name, value);
    phaseList.append(row);
  }

  const recommendationList = document.querySelector('#recommendations');
  recommendationList.replaceChildren();
  for (const [text, kind] of recommendationsFor(report)) addRecommendation(recommendationList, text, kind);

  renderResources(report);
  setText(
    'resource-note',
    `Resource transfer sizes are exposed by the browser and may be incomplete for cross-origin assets (${report.resourceTransferCoverage}% reported). The network total is an approximate response-byte count.`,
  );
  const time = new Date(report.measuredAt);
  setText('run-meta', `Chromium · 1365 × 768 · ${time.toLocaleString()} · ${report.requestCount} page requests observed`);
  reportSection.hidden = false;
  reportSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function showStatus(message, kind) {
  statusMessage.textContent = message;
  statusMessage.className = `status-message status-${kind}`;
  statusMessage.hidden = false;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  reportSection.hidden = true;
  statusMessage.hidden = true;
  button.disabled = true;
  button.classList.add('is-loading');
  button.querySelector('span:first-child').textContent = 'Analyzing…';
  input.disabled = true;
  showStatus('Starting a clean browser visit. This usually takes a few seconds.', 'loading');

  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: input.value }),
      signal: AbortSignal.timeout(50_000),
    });
    if (!response.headers.get('content-type')?.includes('application/json')) {
      throw new Error('The analysis service returned an unexpected response. Try again later.');
    }
    const result = await response.json();
    if (!response.ok) throw new Error(result.message || 'The analysis could not be completed.');
    statusMessage.hidden = true;
    renderReport(result);
  } catch (error) {
    const message = error.name === 'TimeoutError'
      ? 'This analysis took too long. Try again later or use a simpler page.'
      : error.message || 'The analysis could not be completed. Try again later.';
    showStatus(message, 'error');
  } finally {
    button.disabled = false;
    button.classList.remove('is-loading');
    button.querySelector('span:first-child').textContent = 'Analyze site';
    input.disabled = false;
  }
});

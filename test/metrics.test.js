import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizePerformance } from '../src/measure.js';

test('computes navigation phases and Core Web Vital values', () => {
  const result = summarizePerformance({
    navigation: {
      startTime: 0,
      domainLookupStart: 10,
      domainLookupEnd: 30,
      connectStart: 30,
      connectEnd: 90,
      secureConnectionStart: 40,
      requestStart: 100,
      responseStart: 250,
      responseEnd: 330,
      domInteractive: 400,
      domContentLoadedEventEnd: 450,
      loadEventEnd: 700,
    },
    paints: [{ name: 'first-contentful-paint', startTime: 180 }],
    vitals: { lcp: 1200.2, cls: 0.1246 },
  });

  assert.deepEqual(result.phases, {
    dns: 20,
    tcp: 60,
    tls: 50,
    ttfb: 150,
    responseDownload: 80,
    domInteractive: 400,
    domContentLoaded: 450,
    load: 700,
  });
  assert.equal(result.fcp, 180);
  assert.equal(result.lcp, 1200);
  assert.equal(result.cls, 0.125);
});

test('summarizes resources without retaining their paths or queries', () => {
  const result = summarizePerformance({
    resources: [
      { name: 'https://cdn.example.test/assets/app.js?token=private', initiatorType: 'script', duration: 220, transferSize: 1800 },
      { name: 'https://images.example.test/photo.jpg', initiatorType: 'img', duration: 80, transferSize: 0 },
    ],
  });
  assert.equal(result.resourceCount, 2);
  assert.equal(result.resourceTransferBytes, 1800);
  assert.equal(result.resourceTransferCoverage, 50);
  assert.deepEqual(result.slowResources[0], {
    host: 'cdn.example.test',
    type: 'script',
    durationMs: 220,
    transferBytes: 1800,
  });
  assert.equal(JSON.stringify(result).includes('token'), false);
});

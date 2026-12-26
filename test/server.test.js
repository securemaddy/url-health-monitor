import test from 'node:test';
import assert from 'node:assert/strict';
import { request as httpRequest } from 'node:http';
import { createServer } from '../src/server.js';

async function withServer(run) {
  const server = createServer({
    analyze: async (url) => ({
      host: new URL(url).hostname,
      statusCode: 200,
      phases: { ttfb: 42 },
      measuredAt: '2026-01-01T00:00:00.000Z',
    }),
    trustProxy: false,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await run(`http://127.0.0.1:${server.address().port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test('serves the landing page and health check with security headers', async () => {
  await withServer(async (baseUrl) => {
    const health = await fetch(`${baseUrl}/healthz`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).status, 'ok');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');

    const home = await fetch(baseUrl);
    assert.equal(home.status, 200);
    assert.match(await home.text(), /See what your users/);

    const script = await fetch(`${baseUrl}/app.js`);
    assert.equal(script.status, 200);
    assert.equal(script.headers.get('cache-control'), 'no-cache');
    assert.match(await script.text(), /unexpected response/);
  });
});

test('accepts public URLs and returns an ephemeral report', async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/analyze`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'www.example.com' }),
    });
    assert.equal(response.status, 200);
    assert.equal((await response.json()).host, 'www.example.com');
    assert.equal(response.headers.get('cache-control'), 'no-store');
  });
});

test('rejects unsafe inputs before starting an analysis', async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/analyze`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data' }),
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'invalid_target');
  });
});

test('applies a bounded anonymous rate limit', async () => {
  await withServer(async (baseUrl) => {
    const send = () => fetch(`${baseUrl}/api/analyze`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'file:///etc/passwd' }),
    });
    const responses = await Promise.all([send(), send(), send(), send()]);
    assert.deepEqual(responses.map((response) => response.status).sort(), [400, 400, 400, 429]);
  });
});

test('remains available when a client disconnects during analysis', async () => {
  let analysisStarted;
  const started = new Promise((resolve) => {
    analysisStarted = resolve;
  });
  let finishAnalysis;
  const delayedAnalysis = new Promise((resolve) => {
    finishAnalysis = resolve;
  });
  const server = createServer({
    analyze: async () => {
      analysisStarted();
      await delayedAnalysis;
      return { host: 'example.com', statusCode: 200, phases: {}, measuredAt: '2026-01-01T00:00:00.000Z' };
    },
    trustProxy: false,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  try {
    const request = httpRequest(`http://127.0.0.1:${server.address().port}/api/analyze`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
    });
    request.on('error', () => {});
    request.end(JSON.stringify({ url: 'https://example.com' }));
    await started;
    request.destroy();
    finishAnalysis();
    await new Promise((resolve) => setTimeout(resolve, 20));

    const health = await fetch(`http://127.0.0.1:${server.address().port}/healthz`);
    assert.equal(health.status, 200);
  } finally {
    finishAnalysis();
    await new Promise((resolve) => server.close(resolve));
  }
});

import { createServer as createHttpServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { AnalysisError, analyzeTarget } from './measure.js';
import { normalizeTarget, UnsafeTargetError } from './url-safety.js';

const PUBLIC_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'public');
const BODY_LIMIT = 4096;
const RATE_WINDOW_MS = 10 * 60 * 1000;
const RATE_LIMIT = 3;
const MAX_CONCURRENT_ANALYSES = 2;

const ASSETS = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/styles.css', ['styles.css', 'text/css; charset=utf-8']],
]);

function clientAddress(request, trustProxy) {
  if (trustProxy) {
    const forwarded = request.headers['x-forwarded-for'];
    if (typeof forwarded === 'string') {
      const address = forwarded.split(',').at(-1)?.trim();
      if (address) return address;
    }
  }
  return request.socket.remoteAddress ?? 'unknown';
}

function checkRateLimit(rateBuckets, address, now = Date.now()) {
  const current = (rateBuckets.get(address) ?? []).filter((time) => now - time < RATE_WINDOW_MS);
  if (current.length >= RATE_LIMIT) {
    rateBuckets.set(address, current);
    return false;
  }
  current.push(now);
  rateBuckets.set(address, current);
  return true;
}

function securityHeaders(response) {
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('X-Frame-Options', 'DENY');
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  response.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  );
}

function sendJson(response, status, body, requestId, extraHeaders = {}) {
  if (response.destroyed || response.socket?.destroyed) return;
  const payload = Buffer.from(JSON.stringify(body));
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': payload.length,
    'Cache-Control': 'no-store',
    'X-Request-Id': requestId,
    ...extraHeaders,
  });
  response.end(payload);
}

async function readJsonBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > BODY_LIMIT) throw new Error('BODY_TOO_LARGE');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new Error('INVALID_JSON');
  }
}

function logEvent(event, fields = {}) {
  process.stdout.write(`${JSON.stringify({ time: new Date().toISOString(), event, ...fields })}\n`);
}

export function createServer({ analyze = analyzeTarget, trustProxy = process.env.TRUST_PROXY === 'true' } = {}) {
  const rateBuckets = new Map();
  let activeAnalyses = 0;
  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [address, times] of rateBuckets) {
      const recent = times.filter((time) => now - time < RATE_WINDOW_MS);
      if (recent.length === 0) rateBuckets.delete(address);
      else rateBuckets.set(address, recent);
    }
  }, RATE_WINDOW_MS).unref();

  const server = createHttpServer(async (request, response) => {
    securityHeaders(response);
    const requestId = randomUUID();
    let requestUrl;
    try {
      requestUrl = new URL(request.url, 'http://localhost');
    } catch {
      sendJson(response, 400, { error: 'invalid_request', message: 'The request could not be understood.' }, requestId);
      return;
    }

    if (request.method === 'GET' && requestUrl.pathname === '/healthz') {
      sendJson(response, 200, { status: 'ok' }, requestId);
      return;
    }

    if (request.method === 'GET' && ASSETS.has(requestUrl.pathname)) {
      const [filename, contentType] = ASSETS.get(requestUrl.pathname);
      try {
        const contents = await readFile(join(PUBLIC_DIR, filename));
        response.writeHead(200, {
          'Content-Type': contentType,
          'Content-Length': contents.length,
          'Cache-Control': ['index.html', 'app.js'].includes(filename) ? 'no-cache' : 'public, max-age=300',
          'X-Request-Id': requestId,
        });
        response.end(contents);
      } catch {
        response.writeHead(500, { 'Content-Length': 0, 'X-Request-Id': requestId }).end();
      }
      return;
    }

    if (request.method !== 'POST' || requestUrl.pathname !== '/api/analyze') {
      sendJson(response, 404, { error: 'not_found', message: 'That page could not be found.' }, requestId);
      return;
    }

    if (!String(request.headers['content-type'] ?? '').toLowerCase().startsWith('application/json')) {
      sendJson(response, 415, { error: 'unsupported_media_type', message: 'Send the website address as JSON.' }, requestId);
      return;
    }

    const address = clientAddress(request, trustProxy);
    if (!checkRateLimit(rateBuckets, address)) {
      sendJson(
        response,
        429,
        { error: 'rate_limited', message: 'You have reached the analysis limit. Try again in a few minutes.' },
        requestId,
        { 'Retry-After': '600' },
      );
      return;
    }
    if (activeAnalyses >= MAX_CONCURRENT_ANALYSES) {
      sendJson(
        response,
        503,
        { error: 'busy', message: 'All analysis slots are in use. Try again shortly.' },
        requestId,
        { 'Retry-After': '15' },
      );
      return;
    }

    let body;
    try {
      body = await readJsonBody(request);
    } catch (error) {
      const tooLarge = error.message === 'BODY_TOO_LARGE';
      sendJson(response, tooLarge ? 413 : 400, {
        error: tooLarge ? 'request_too_large' : 'invalid_json',
        message: tooLarge ? 'The request is too large.' : 'Send a valid JSON request.',
      }, requestId);
      return;
    }

    let target;
    try {
      target = normalizeTarget(body?.url);
    } catch (error) {
      const message = error instanceof UnsafeTargetError ? error.message : 'Enter a valid public website address.';
      sendJson(response, 400, { error: 'invalid_target', message }, requestId);
      return;
    }

    activeAnalyses += 1;
    const started = Date.now();
    try {
      const report = await analyze(target.href);
      sendJson(response, 200, report, requestId);
      logEvent('analysis_complete', {
        requestId,
        durationMs: Date.now() - started,
        statusCode: report.statusCode,
        result: 'complete',
      });
    } catch (error) {
      const safeError = error instanceof AnalysisError || error instanceof UnsafeTargetError ? error : null;
      const code = safeError?.code ?? 'analysis_failed';
      const status = code === 'UNSAFE_TARGET' ? 400
        : code === 'destination_unreachable' ? 502
          : code === 'analysis_timeout' ? 504
            : 500;
      const message = safeError?.message ?? 'The analysis could not be completed. Try again later.';
      sendJson(response, status, { error: code, message }, requestId);
      logEvent('analysis_failed', {
        requestId,
        durationMs: Date.now() - started,
        errorCode: code,
      });
    } finally {
      activeAnalyses -= 1;
    }
  });
  server.on('connection', (socket) => {
    socket.on('error', (error) => {
      logEvent('client_socket_error', { errorCode: error.code ?? 'unknown' });
    });
  });
  server.once('close', () => clearInterval(cleanupTimer));
  return server;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const server = createServer();
  const port = Number(process.env.PORT ?? 8081);
  server.listen(port, '0.0.0.0', () => {
    logEvent('server_listening', { port });
  });
  const shutdown = () => server.close(() => process.exit(0));
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

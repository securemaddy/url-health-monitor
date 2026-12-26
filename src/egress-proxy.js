import http from 'node:http';
import net from 'node:net';
import { performance } from 'node:perf_hooks';
import { Transform } from 'node:stream';
import { isPublicAddress, resolvePublicAddresses, UnsafeTargetError } from './url-safety.js';

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'authorization',
  'referer',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
]);

function parseAuthority(authority) {
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    if (end < 0 || authority[end + 1] !== ':') throw new UnsafeTargetError();
    return { hostname: authority.slice(1, end), port: Number(authority.slice(end + 2)) };
  }

  const colon = authority.lastIndexOf(':');
  if (colon <= 0) throw new UnsafeTargetError();
  return { hostname: authority.slice(0, colon), port: Number(authority.slice(colon + 1)) };
}

export class SafeEgressProxy {
  constructor({
    maxRequests = 100,
    maxResponseBytes = 15 * 1024 * 1024,
    lookup = resolvePublicAddresses,
    initialHost,
    initialAddresses,
    initialDnsMs,
  } = {}) {
    this.maxRequests = maxRequests;
    this.maxResponseBytes = maxResponseBytes;
    this.lookup = lookup;
    this.initialHost = initialHost?.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
    this.initialAddresses = initialAddresses;
    this.hostTimings = new Map();
    if (this.initialHost && Array.isArray(initialAddresses)) {
      if (initialAddresses.some((record) => !isPublicAddress(record.address))) {
        throw new UnsafeTargetError();
      }
      this.hostTimings.set(this.initialHost, { dnsMs: initialDnsMs, tcpMs: null });
    }
    this.requestCount = 0;
    this.responseBytes = 0;
    this.sockets = new Set();
    this.server = http.createServer((request, response) => {
      void this.#handleHttp(request, response);
    });
    this.server.on('connect', (request, socket, head) => {
      void this.#handleConnect(request, socket, head);
    });
    this.server.on('connection', (socket) => {
      this.sockets.add(socket);
      socket.on('error', () => socket.destroy());
      socket.once('close', () => this.sockets.delete(socket));
    });
    this.server.on('clientError', (_error, socket) => socket.destroy());
  }

  async listen() {
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, '127.0.0.1', resolve);
    });
    return `http://127.0.0.1:${this.server.address().port}`;
  }

  async close() {
    for (const socket of this.sockets) socket.destroy();
    if (!this.server.listening) return;
    await new Promise((resolve) => this.server.close(resolve));
  }

  #consumeRequestBudget() {
    this.requestCount += 1;
    return this.requestCount <= this.maxRequests;
  }

  #remainingBytes() {
    return this.maxResponseBytes - this.responseBytes;
  }

  #recordHostTiming(hostname, phase, value) {
    const host = hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
    const timing = this.hostTimings.get(host) ?? { dnsMs: null, tcpMs: null };
    if (timing[phase] === null && Number.isFinite(value)) timing[phase] = Math.round(value);
    this.hostTimings.set(host, timing);
  }

  async #resolveHost(hostname) {
    const host = hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
    if (host === this.initialHost && Array.isArray(this.initialAddresses)) {
      return this.initialAddresses;
    }
    const started = performance.now();
    const addresses = await this.lookup(hostname);
    this.#recordHostTiming(host, 'dnsMs', performance.now() - started);
    return addresses;
  }

  #sendError(response, status, message) {
    if (response.destroyed || response.socket?.destroyed) return;
    if (response.headersSent) {
      response.destroy();
      return;
    }
    const body = `${message}\n`;
    response.writeHead(status, {
      'content-type': 'text/plain; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store',
      connection: 'close',
    });
    response.end(body);
  }

  async #handleHttp(request, response) {
    if (!this.#consumeRequestBudget()) {
      this.#sendError(response, 429, 'Request budget exceeded');
      return;
    }

    let target;
    try {
      target = new URL(request.url);
      if (
        target.protocol !== 'http:'
        || target.username
        || target.password
        || (target.port && target.port !== '80')
      ) {
        throw new UnsafeTargetError();
      }
      if (!['GET', 'HEAD'].includes(request.method) || request.headers.upgrade) {
        this.#sendError(response, 405, 'Method not allowed');
        return;
      }
      const addresses = await this.#resolveHost(target.hostname);
      const address = addresses[0];
      const headers = Object.fromEntries(
        Object.entries(request.headers).filter(([name]) => !HOP_BY_HOP_HEADERS.has(name.toLowerCase()) && name.toLowerCase() !== 'host'),
      );
      headers.host = target.host;
      headers.connection = 'close';

      const upstream = http.request({
        hostname: address.address,
        family: address.family,
        port: 80,
        method: request.method,
        path: `${target.pathname}${target.search}`,
        headers,
        timeout: 10000,
      }, (upstreamResponse) => {
        upstreamResponse.on('error', () => response.destroy());
        upstreamResponse.on('aborted', () => response.destroy());
        const contentLength = Number(upstreamResponse.headers['content-length']);
        if (Number.isFinite(contentLength) && contentLength > this.#remainingBytes()) {
          upstreamResponse.destroy();
          this.#sendError(response, 413, 'Response budget exceeded');
          return;
        }

        const cleanHeaders = Object.fromEntries(
          Object.entries(upstreamResponse.headers).filter(([name]) => !HOP_BY_HOP_HEADERS.has(name.toLowerCase())),
        );
        response.writeHead(upstreamResponse.statusCode ?? 502, cleanHeaders);
        const limiter = new Transform({
          transform: (chunk, _encoding, callback) => {
            this.responseBytes += chunk.length;
            if (this.responseBytes > this.maxResponseBytes) {
              callback(new Error('Response budget exceeded'));
              return;
            }
            callback(null, chunk);
          },
        });
        limiter.on('error', () => response.destroy());
        upstreamResponse.pipe(limiter).pipe(response);
      });
      const connectStarted = performance.now();
      upstream.once('socket', (socket) => {
        if (socket.connecting) {
          socket.once('connect', () => this.#recordHostTiming(target.hostname, 'tcpMs', performance.now() - connectStarted));
        } else {
          this.#recordHostTiming(target.hostname, 'tcpMs', 0);
        }
      });
      upstream.on('timeout', () => upstream.destroy(new Error('Upstream timed out')));
      upstream.on('error', () => this.#sendError(response, 502, 'The destination could not be reached'));
      request.resume();
      upstream.end();
    } catch (error) {
      if (error instanceof UnsafeTargetError) {
        this.#sendError(response, 403, error.message);
        return;
      }
      this.#sendError(response, 400, 'Invalid proxy request');
    }
  }

  async #handleConnect(request, clientSocket, head) {
    if (!this.#consumeRequestBudget()) {
      clientSocket.end('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n');
      return;
    }

    let remoteSocket;
    clientSocket.on('error', () => remoteSocket?.destroy());
    try {
      const { hostname, port } = parseAuthority(request.url);
      if (port !== 443) throw new UnsafeTargetError();
      const addresses = await this.#resolveHost(hostname);
      if (clientSocket.destroyed) return;
      const address = addresses[0];
      remoteSocket = net.connect({ host: address.address, family: address.family, port });
      this.sockets.add(remoteSocket);
      clientSocket.once('close', () => remoteSocket.destroy());
      remoteSocket.once('close', () => {
        this.sockets.delete(remoteSocket);
        clientSocket.destroy();
      });
      remoteSocket.setTimeout(30000, () => remoteSocket.destroy());
      const connectStarted = performance.now();
      await new Promise((resolve, reject) => {
        const cleanup = () => {
          remoteSocket.off('connect', onConnect);
          remoteSocket.off('error', onError);
          remoteSocket.off('close', onClose);
        };
        const onConnect = () => {
          cleanup();
          resolve();
        };
        const onError = (error) => {
          cleanup();
          reject(error);
        };
        const onClose = () => {
          cleanup();
          reject(new Error('Upstream connection closed before connecting'));
        };
        remoteSocket.once('connect', onConnect);
        remoteSocket.once('error', onError);
        remoteSocket.once('close', onClose);
      });
      remoteSocket.on('error', () => clientSocket.destroy());
      this.#recordHostTiming(hostname, 'tcpMs', performance.now() - connectStarted);

      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) remoteSocket.write(head);
      remoteSocket.on('data', (chunk) => {
        this.responseBytes += chunk.length;
        if (this.responseBytes > this.maxResponseBytes) {
          remoteSocket.destroy();
          clientSocket.destroy();
        }
      });
      clientSocket.pipe(remoteSocket);
      remoteSocket.pipe(clientSocket);
    } catch (error) {
      remoteSocket?.destroy();
      if (error instanceof UnsafeTargetError) {
        clientSocket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      } else {
        clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
      }
    }
  }
}

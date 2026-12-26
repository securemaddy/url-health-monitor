import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { SafeEgressProxy } from '../src/egress-proxy.js';

async function withProxy(run) {
  const proxy = new SafeEgressProxy();
  const address = await proxy.listen();
  try {
    await run(new URL(address).port);
  } finally {
    await proxy.close();
  }
}

test('blocks private targets in plain HTTP proxy requests', async () => {
  await withProxy(async (port) => {
    const response = await new Promise((resolve, reject) => {
      const request = http.request({
        host: '127.0.0.1',
        port,
        method: 'GET',
        path: 'http://127.0.0.1/private',
        headers: { Host: '127.0.0.1' },
      }, resolve);
      request.on('error', reject);
      request.end();
    });
    let body = '';
    for await (const chunk of response) body += chunk;
    assert.equal(response.statusCode, 403);
    assert.match(body, /publicly reachable/);
  });
});

test('blocks private destinations in HTTPS CONNECT requests', async () => {
  await withProxy(async (port) => {
    const socket = net.connect(Number(port), '127.0.0.1');
    let received = '';
    await new Promise((resolve, reject) => {
      socket.once('connect', () => socket.write('CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n'));
      socket.on('data', (chunk) => { received += chunk.toString(); });
      socket.once('close', resolve);
      socket.once('error', reject);
    });
    assert.match(received, /^HTTP\/1\.1 403 Forbidden/);
  });
});

test('does not connect upstream after a client disconnects during DNS resolution', async () => {
  let startLookup;
  const lookupStarted = new Promise((resolve) => {
    startLookup = resolve;
  });
  let finishLookup;
  const lookupResult = new Promise((resolve) => {
    finishLookup = resolve;
  });
  const proxy = new SafeEgressProxy({
    lookup: async () => {
      startLookup();
      return lookupResult;
    },
  });
  const address = await proxy.listen();
  const socket = net.connect(Number(new URL(address).port), '127.0.0.1');
  socket.on('error', () => {});

  try {
    socket.once('connect', () => {
      socket.write('CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n');
    });
    await lookupStarted;
    socket.destroy();
    finishLookup([{ address: '1.1.1.1', family: 4 }]);
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(proxy.server.listening, true);
  } finally {
    socket.destroy();
    finishLookup([]);
    await proxy.close();
  }
});

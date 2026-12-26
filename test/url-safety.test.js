import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isPublicAddress,
  normalizeTarget,
  resolvePublicAddresses,
  UnsafeTargetError,
} from '../src/url-safety.js';

test('normalizes a bare public domain to HTTPS', () => {
  const target = normalizeTarget('  www.linkedin.com/path?view=1#section  ');
  assert.equal(target.href, 'https://www.linkedin.com/path?view=1');
});

test('allows standard HTTP and HTTPS targets', () => {
  assert.equal(normalizeTarget('http://example.com').protocol, 'http:');
  assert.equal(normalizeTarget('https://example.com').protocol, 'https:');
});

test('rejects unsupported schemes, credentials, and nonstandard ports', () => {
  for (const value of [
    'file:///etc/passwd',
    'ftp://example.com',
    'https://user:password@example.com',
    'https://example.com:8443',
  ]) {
    assert.throws(() => normalizeTarget(value), UnsafeTargetError, value);
  }
});

test('rejects local names and private or reserved IP literals', () => {
  for (const value of [
    'localhost',
    'service.local',
    '169.254.169.254',
    '127.0.0.1',
    '10.0.0.1',
    '172.20.0.1',
    '192.168.1.1',
    '[::1]',
    '[fc00::1]',
    '[fe80::1]',
    '[::ffff:127.0.0.1]',
  ]) {
    assert.throws(() => normalizeTarget(value), UnsafeTargetError, value);
  }
});

test('recognizes only globally routable unicast addresses as public', () => {
  assert.equal(isPublicAddress('8.8.8.8'), true);
  assert.equal(isPublicAddress('2606:4700:4700::1111'), true);
  assert.equal(isPublicAddress('100.64.0.1'), false);
  assert.equal(isPublicAddress('192.0.2.10'), false);
  assert.equal(isPublicAddress('224.0.0.1'), false);
  assert.equal(isPublicAddress('::ffff:10.0.0.1'), false);
});

test('rejects a DNS name if any answer resolves to a non-public address', async () => {
  const lookup = async () => [
    { address: '8.8.8.8', family: 4 },
    { address: '192.168.1.20', family: 4 },
  ];
  await assert.rejects(resolvePublicAddresses('mixed.example', lookup), UnsafeTargetError);
});

test('returns resolved public addresses for safe proxy pinning', async () => {
  const records = [{ address: '8.8.8.8', family: 4 }];
  const lookup = async () => records;
  assert.deepEqual(await resolvePublicAddresses('public.example', lookup), records);
});

import dns from 'node:dns/promises';
import net from 'node:net';
import ipaddr from 'ipaddr.js';

const MAX_URL_LENGTH = 2048;
const DENIED_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.home.arpa',
  '.lan',
  '.onion',
];

function isDeniedHostname(hostname) {
  return hostname === 'localhost'
    || !hostname.includes('.')
    || DENIED_HOST_SUFFIXES.some((suffix) => hostname.endsWith(suffix));
}

export class UnsafeTargetError extends Error {
  constructor(message = 'Only publicly reachable websites can be analyzed.') {
    super(message);
    this.name = 'UnsafeTargetError';
    this.code = 'UNSAFE_TARGET';
  }
}

export function isPublicAddress(value) {
  if (typeof value !== 'string' || !net.isIP(value)) return false;

  try {
    let address = ipaddr.parse(value);
    if (address.kind() === 'ipv6' && address.isIPv4MappedAddress()) {
      address = address.toIPv4Address();
    }
    return address.range() === 'unicast';
  } catch {
    return false;
  }
}

export function normalizeTarget(input) {
  if (typeof input !== 'string') {
    throw new UnsafeTargetError('Enter a website address to analyze.');
  }

  let value = input.trim();
  if (!value) throw new UnsafeTargetError('Enter a website address to analyze.');
  if (value.length > MAX_URL_LENGTH) {
    throw new UnsafeTargetError('The website address is too long.');
  }

  if (!/^[a-z][a-z\d+.-]*:\/\//i.test(value)) value = `https://${value}`;

  let target;
  try {
    target = new URL(value);
  } catch {
    throw new UnsafeTargetError('Enter a valid website address.');
  }

  if (!['http:', 'https:'].includes(target.protocol)) {
    throw new UnsafeTargetError('Only HTTP and HTTPS websites are supported.');
  }
  if (target.username || target.password) {
    throw new UnsafeTargetError('Website addresses with embedded credentials are not allowed.');
  }
  if (target.port) {
    throw new UnsafeTargetError('Only standard HTTP and HTTPS ports are supported.');
  }

  const hostname = target.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (!hostname || (!net.isIP(hostname) && isDeniedHostname(hostname))) {
    throw new UnsafeTargetError();
  }
  if (net.isIP(hostname) && !isPublicAddress(hostname)) throw new UnsafeTargetError();

  target.hostname = hostname;
  target.hash = '';
  return target;
}

export async function resolvePublicAddresses(hostname, lookup = dns.lookup) {
  const normalizedHost = hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (net.isIP(normalizedHost)) {
    if (!isPublicAddress(normalizedHost)) throw new UnsafeTargetError();
    return [{ address: normalizedHost, family: net.isIP(normalizedHost) }];
  }
  if (isDeniedHostname(normalizedHost.toLowerCase())) throw new UnsafeTargetError();

  let records;
  try {
    records = await lookup(normalizedHost, { all: true, verbatim: true });
  } catch {
    throw new UnsafeTargetError('The website address could not be resolved.');
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw new UnsafeTargetError('The website address could not be resolved.');
  }
  if (records.some((record) => !isPublicAddress(record.address))) {
    throw new UnsafeTargetError();
  }
  return records;
}

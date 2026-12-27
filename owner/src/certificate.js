'use strict';

const { generateKeyPairSync, randomBytes, sign, X509Certificate } = require('node:crypto');
const { isIP } = require('node:net');

const DAY = 86_400_000;
const MAX_DAYS = 397;

/** Object names, already encoded. */
const OID = Object.freeze({
  ecdsaSha256: '06082a8648ce3d040302',
  commonName: '0603550403',
  basicConstraints: '0603551d13',
  keyUsage: '0603551d0f',
  extendedKeyUsage: '0603551d25',
  subjectAltName: '0603551d11',
  serverAuth: '06082b06010505070301',
});

/**
 * Make a key and a certificate for the owner screen, so the connection from a
 * phone is encrypted. No company signed it, so a browser warns the first time.
 * Compare the fingerprint then. Store the result, and keep `key` private.
 * @param {{ hosts: string[], days?: number, clock?: () => number }} opts the names or addresses that people type
 * @returns {{ key: string, cert: string, fingerprint: string, expiresTs: number }}
 */
function createCertificate(opts) {
  const hosts = opts && opts.hosts;
  if (!Array.isArray(hosts) || hosts.length === 0 || hosts.length > 32) {
    throw new TypeError('hosts must be a list of 1 to 32 names or addresses');
  }
  const days = opts.days === undefined ? MAX_DAYS : opts.days;
  if (!Number.isInteger(days) || days < 1 || days > MAX_DAYS) {
    throw new TypeError(`days must be 1 to ${MAX_DAYS}`);
  }
  // A home gateway may boot with a slow clock, so the start lies a day back.
  const now = Math.floor((opts.clock || Date.now)() / 1000) * 1000;
  const expiresTs = now + days * DAY;
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });

  const algorithm = sequence(hex(OID.ecdsaSha256));
  const name = sequence(tlv(0x31, sequence(hex(OID.commonName), tlv(0x0c, Buffer.from('hubvik')))));
  const serial = randomBytes(16);
  // A positive number with no leading zero.
  serial[0] = (serial[0] & 0x7f) | 0x40;
  const extension = (/** @type {string} */ id, /** @type {Buffer} */ value, critical = false) =>
    sequence(hex(id), critical ? hex('0101ff') : Buffer.alloc(0), tlv(0x04, value));
  const body = sequence(
    tlv(0xa0, hex('020102')),
    tlv(0x02, serial),
    algorithm,
    name,
    sequence(time(now - DAY), time(expiresTs)),
    name,
    publicKey.export({ type: 'spki', format: 'der' }),
    tlv(
      0xa3,
      sequence(
        extension(OID.basicConstraints, sequence(), true),
        extension(OID.keyUsage, hex('03020780'), true),
        extension(OID.extendedKeyUsage, sequence(hex(OID.serverAuth))),
        extension(OID.subjectAltName, sequence(...hosts.map(altName))),
      ),
    ),
  );
  const signature = sign('sha256', body, privateKey);
  const der = sequence(body, algorithm, tlv(0x03, Buffer.from([0]), signature));
  const lines = der.toString('base64').match(/.{1,64}/g) || [];
  const cert = `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
  return {
    key: String(privateKey.export({ type: 'pkcs8', format: 'pem' })),
    cert,
    fingerprint: new X509Certificate(cert).fingerprint256,
    expiresTs,
  };
}

/**
 * @param {string} host
 * @returns {Buffer}
 */
function altName(host) {
  const kind = typeof host === 'string' ? isIP(host) : 0;
  if (kind === 4) return tlv(0x87, Buffer.from(host.split('.').map(Number)));
  if (kind === 6) {
    if (host.includes('%')) throw new TypeError(`not a host name: ${host}`);
    return tlv(0x87, ipv6Bytes(host));
  }
  if (typeof host !== 'string' || !/^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63}){0,8}$/i.test(host)) {
    throw new TypeError(`not a host name: ${String(host).slice(0, 64)}`);
  }
  return tlv(0x82, Buffer.from(host.toLowerCase()));
}

/**
 * @param {string} host
 * @returns {Buffer}
 */
function ipv6Bytes(host) {
  const short = new URL(`http://[${host}]/`).hostname.slice(1, -1);
  const [head, tail] = short.split('::').map((part) => (part ? part.split(':') : []));
  const groups = tail
    ? [...head, ...new Array(8 - head.length - tail.length).fill('0'), ...tail]
    : head;
  return Buffer.from(groups.map((group) => group.padStart(4, '0')).join(''), 'hex');
}

/**
 * @param {number} ts
 * @returns {Buffer}
 */
function time(ts) {
  const digits = new Date(ts).toISOString().replace(/[-:T]|\.\d+/g, '');
  // Dates from 2050 on need the long form.
  return digits < '2050' ? tlv(0x17, Buffer.from(digits.slice(2))) : tlv(0x18, Buffer.from(digits));
}

/**
 * @param {...Buffer} parts
 * @returns {Buffer}
 */
function sequence(...parts) {
  return tlv(0x30, ...parts);
}

/**
 * One DER value: a type, a length, and the content.
 * @param {number} type
 * @param {...Buffer} parts
 * @returns {Buffer}
 */
function tlv(type, ...parts) {
  const content = Buffer.concat(parts);
  const { length } = content;
  if (length < 128) return Buffer.concat([Buffer.from([type, length]), content]);
  const size = length < 256 ? [0x81, length] : [0x82, length >> 8, length & 255];
  return Buffer.concat([Buffer.from([type, ...size]), content]);
}

/**
 * @param {string} value
 * @returns {Buffer}
 */
function hex(value) {
  return Buffer.from(value, 'hex');
}

module.exports = { createCertificate };

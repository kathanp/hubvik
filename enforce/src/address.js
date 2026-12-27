'use strict';

const { BlockList, isIP } = require('node:net');

/** Ranges that are never one remote host: loopback, link-local, multicast, reserved. */
const NEVER = new BlockList();
NEVER.addSubnet('0.0.0.0', 8, 'ipv4');
NEVER.addSubnet('127.0.0.0', 8, 'ipv4');
NEVER.addSubnet('169.254.0.0', 16, 'ipv4');
NEVER.addSubnet('224.0.0.0', 4, 'ipv4');
NEVER.addSubnet('240.0.0.0', 4, 'ipv4');
NEVER.addAddress('::', 'ipv6');
NEVER.addAddress('::1', 'ipv6');
NEVER.addSubnet('fe80::', 10, 'ipv6');
NEVER.addSubnet('ff00::', 8, 'ipv6');

/**
 * Lowercase, colon-separated unicast MAC. Null for anything else, including
 * broadcast, multicast, and the all-zero address.
 * @param {unknown} value
 * @returns {string | null}
 */
function normalizeMac(value) {
  if (typeof value !== 'string') return null;
  const mac = value.toLowerCase().replaceAll('-', ':');
  if (!/^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/.test(mac)) return null;
  if (mac === '00:00:00:00:00:00') return null;
  if ((Number.parseInt(mac.slice(0, 2), 16) & 1) === 1) return null;
  return mac;
}

/**
 * Canonical address. IPv4-mapped IPv6 becomes IPv4. A zone id is rejected.
 * @param {unknown} value
 * @returns {{ ip: string, family: 'ipv4' | 'ipv6' } | null}
 */
function normalizeIp(value) {
  if (typeof value !== 'string' || value.includes('%')) return null;
  const kind = isIP(value);
  if (kind === 4) return { ip: value, family: 'ipv4' };
  if (kind !== 6) return null;
  const ip = new URL(`http://[${value}]/`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(ip);
  if (!mapped) return { ip, family: 'ipv6' };
  const high = Number.parseInt(mapped[1], 16);
  const low = Number.parseInt(mapped[2], 16);
  return { ip: `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`, family: 'ipv4' };
}

/**
 * @param {{ ip: string, family: 'ipv4' | 'ipv6' }} address
 * @returns {boolean}
 */
function isNeverBlockable(address) {
  return NEVER.check(address.ip, address.family);
}

/**
 * Add one address or CIDR to a list. Returns false when the text is neither.
 * @param {BlockList} list
 * @param {unknown} value
 * @returns {boolean}
 */
function addRange(list, value) {
  if (typeof value !== 'string') return false;
  const [head, bits, extra] = value.split('/');
  const address = normalizeIp(head);
  if (!address || extra !== undefined) return false;
  if (bits === undefined) {
    list.addAddress(address.ip, address.family);
    return true;
  }
  const max = address.family === 'ipv4' ? 32 : 128;
  if (!/^\d{1,3}$/.test(bits) || Number(bits) > max) return false;
  list.addSubnet(address.ip, Number(bits), address.family);
  return true;
}

module.exports = { normalizeMac, normalizeIp, isNeverBlockable, addRange };

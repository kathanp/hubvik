'use strict';

const { isIP } = require('node:net');

/**
 * Render one response hint as nftables rule text. This function never executes a rule.
 * @param {{ action?: string, target?: string, fingerprint?: string, expiryMs?: number }} hint
 * @param {{ table?: string, chain?: string, family?: string }} [opts]
 */
function render(hint, opts = {}) {
  const family = ident(opts.family, 'inet');
  const table = ident(opts.table, 'hubvik');
  const chain = ident(opts.chain, 'forward');
  const action = hint && hint.action ? hint.action : 'review';
  const target = sanitize(hint && hint.target ? hint.target : '');
  const fingerprint = sanitize(hint && hint.fingerprint ? hint.fingerprint : '');
  const expiry = hint && hint.expiryMs ? String(Math.trunc(Number(hint.expiryMs)) || 0) : '0';
  const comment = `hubvik ${fingerprint} exp ${expiry}`;
  if (action === 'review' || action === 'relearn' || !target) {
    return `add rule ${family} ${table} ${chain} comment "${comment}"`;
  }
  const match = targetMatch(target, action === 'block-destination' ? 'daddr' : 'saddr');
  const verb = action === 'rate-limit' ? 'limit rate over 10/second drop' : 'drop';
  return `add rule ${family} ${table} ${chain} ${match} ${verb} comment "${comment}"`;
}

/**
 * @param {string} value
 */
function sanitize(value) {
  if (/[;{}\\#\n\r\s"'`$]/.test(value)) throw new TypeError('hint target is invalid');
  return value;
}

/**
 * @param {unknown} value
 * @param {string} fallback
 * @returns {string}
 */
function ident(value, fallback) {
  const text = value == null || value === '' ? fallback : String(value);
  if (!/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(text)) {
    throw new TypeError('hint target is invalid');
  }
  return text;
}

/**
 * Match a device by its source, or a blocked destination by its destination.
 * A name matches no packet, so it throws instead of becoming a rule for all traffic.
 * @param {string} value
 * @param {'saddr' | 'daddr'} side
 * @returns {string}
 */
function targetMatch(value, side) {
  if (/^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i.test(value)) return `ether ${side} ${value}`;
  const kind = isIP(value);
  if (kind === 4) return `ip ${side} ${value}`;
  if (kind === 6 && !value.includes('%')) return `ip6 ${side} ${value}`;
  throw new TypeError('hint target is not an address');
}

module.exports = { render };

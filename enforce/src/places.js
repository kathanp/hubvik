'use strict';

const { BlockList } = require('node:net');
const { normalizeIp, isNeverBlockable, addRange } = require('./address');
const { EnforceError, clip } = require('./util');

const NAME = /^(?=.{1,253}$)(?:\*\.)?[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})+$/;

/** Private ranges. A DNS answer that points here never opens a hole. */
const PRIVATE = new BlockList();
for (const range of ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10']) {
  addRange(PRIVATE, range);
}
addRange(PRIVATE, 'fc00::/7');

/**
 * @param {{ ip: string, family: 'ipv4' | 'ipv6' }} address
 * @returns {boolean}
 */
function isPrivate(address) {
  return PRIVATE.check(address.ip, address.family);
}

/**
 * Whether a DNS answer may open this address.
 * @param {{ ip: string, family: 'ipv4' | 'ipv6' }} address
 * @returns {boolean}
 */
function mayOpen(address) {
  return !isNeverBlockable(address) && !isPrivate(address);
}

/**
 * Read a list of addresses, ranges, names, and `*.name`.
 * @param {any} places
 * @param {number} max
 * @returns {{ places: string[], ranges: BlockList, fixed: string[] }}
 */
function readPlaces(places, max) {
  const wrong = (/** @type {unknown} */ value) =>
    new EnforceError('PLACE_IS_INVALID', `not a place: ${clip(value)}`);
  if (!Array.isArray(places) || places.length === 0 || places.length > max) {
    throw new EnforceError('PLACE_IS_INVALID', `places must be a list with 1 to ${max} rows`);
  }
  /** @type {Set<string>} */
  const list = new Set();
  const ranges = new BlockList();
  /** @type {string[]} */
  const fixed = [];
  for (const value of places) {
    if (typeof value !== 'string') throw wrong(value);
    const place = value.trim().toLowerCase().replace(/\.$/, '');
    const [head, bits] = place.split('/');
    const address = normalizeIp(head);
    if (address) {
      if (!addRange(ranges, place) || bits === '0') throw wrong(value);
      fixed.push(bits === undefined ? address.ip : `${address.ip}/${bits}`);
    } else if (!NAME.test(place) || /^[\d.]+$/.test(place)) {
      throw wrong(value);
    }
    list.add(place);
  }
  return { places: [...list], ranges, fixed: merge(fixed) };
}

/**
 * The addresses in a DNS answer for a name on the list.
 * @param {string[]} places
 * @param {any} event
 * @returns {string[]}
 */
function answersFor(places, event) {
  if (typeof event.qname !== 'string' || !Array.isArray(event.answers)) return [];
  if (!places.some((place) => covers(place, event.qname))) return [];
  /** @type {string[]} */
  const out = [];
  for (const answer of event.answers.slice(0, 32)) {
    const address = normalizeIp(answer && answer.value);
    if (address && mayOpen(address)) out.push(address.ip);
  }
  return out;
}

/**
 * @param {string} place
 * @param {string} qname
 * @returns {boolean}
 */
function covers(place, qname) {
  const name = qname.toLowerCase().replace(/\.$/, '');
  return place.startsWith('*.') ? name.endsWith(place.slice(1)) : name === place;
}

/**
 * Drop ranges that sit inside another one. The kernel refuses overlaps.
 * @param {string[]} places
 * @returns {string[]}
 */
function merge(places) {
  const bitsOf = (/** @type {string} */ place) =>
    Number(place.split('/')[1] ?? (place.includes(':') ? 128 : 32));
  /** @type {string[]} */
  const kept = [];
  for (const place of [...new Set(places)].sort((a, b) => bitsOf(a) - bitsOf(b))) {
    const [ip] = place.split('/');
    const inside = kept.some((wide) => {
      if (wide.includes(':') !== place.includes(':')) return false;
      const list = new BlockList();
      addRange(list, wide);
      return list.check(ip, ip.includes(':') ? 'ipv6' : 'ipv4');
    });
    if (!inside) kept.push(place);
  }
  return kept;
}

module.exports = { readPlaces, answersFor, mayOpen, isPrivate };

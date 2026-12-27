'use strict';

const DAY = 86_400_000;
/** Different kinds of signs on one day that are worth a message. */
const MIN_KINDS = 3;
/** One visit to a new place can set off many detectors at once. That is one sign. */
const APART_MS = 10 * 60_000;
const { put } = require('./trust');

/**
 * What each small sign means. Signs with one cause share a kind, so one software
 * update cannot count three times. A detector that is not listed is not a sign.
 */
const KINDS = Object.freeze({
  amount: Object.freeze([
    'amount',
    'growth',
    'volume-spike',
    'volume-spike-hourly',
    'upload-ratio-shift',
    'slow-exfil',
    'multi-horizon-exfil',
  ]),
  places: Object.freeze([
    'twin',
    'fan-out',
    'new-destination',
    'new-country',
    'new-asn',
    'new-domain-family',
    'young-domain',
  ]),
  time: Object.freeze(['hour', 'wrong-time', 'day-of-week-drift']),
  manner: Object.freeze([
    'new-port',
    'new-protocol',
    'tls-on-odd-port',
    'new-client-fingerprint',
    'flow-shape-change',
    'protocol-mix-shift',
  ]),
  rhythm: Object.freeze(['new-beacon', 'beacon-change', 'spectral-beacon', 'jitter-beacon']),
  names: Object.freeze(['nxdomain-burst', 'dga', 'dns-tunnel', 'txt-channel', 'fast-flux']),
  home: Object.freeze(['lan-lateral', 'lan-sweep', 'slow-scan', 'vertical-scan']),
});

/** @type {Map<string, string>} */
const KIND_OF = new Map(
  Object.entries(KINDS).flatMap(([kind, ids]) =>
    ids.map((id) => /** @type {[string, string]} */ ([id, kind])),
  ),
);

/** @type {Record<string, string>} */
const TEXT = Object.freeze({
  amount: 'it sends more data than usual',
  places: 'it contacts places that are new or that others like it do not use',
  time: 'it is active at an unusual time',
  manner: 'it talks in a new way',
  rhythm: 'it calls out at regular times',
  names: 'it looks up strange names',
  home: 'it looks around in your home network',
});

/** Adds up small signs. One alone is normal. Several different ones are not. */
class Clues {
  /**
   * @param {number} maxDevices
   */
  constructor(maxDevices) {
    this.maxDevices = maxDevices;
    /** @type {Map<string, { signs: Map<string, number>, last: number, told: number }>} */
    this.devices = new Map();
  }

  /**
   * Remember one sign, unless another one came just before it. Returns the kinds when there are enough of them, at most
   * once a day for each device.
   * @param {string} device
   * @param {unknown} id a detector, or a reason of the learner
   * @param {number} ts
   * @returns {string[] | null}
   */
  add(device, id, ts) {
    const kind = typeof id === 'string' ? KIND_OF.get(id) : undefined;
    if (!kind) return null;
    const row = this.devices.get(device) || { signs: new Map(), last: -Infinity, told: -Infinity };
    if (ts - row.last < APART_MS) return null;
    row.last = ts;
    row.signs.set(kind, ts);
    put(this.devices, device, row, this.maxDevices);
    const kinds = this.of(device, ts);
    if (kinds.length < MIN_KINDS || ts - row.told < DAY) return null;
    row.told = ts;
    return kinds;
  }

  /**
   * The kinds of signs in the last 24 hours.
   * @param {string} device
   * @param {number} now
   * @returns {string[]}
   */
  of(device, now) {
    const row = this.devices.get(device);
    return row ? [...row.signs].filter(([, ts]) => now - ts < DAY).map(([kind]) => kind) : [];
  }
}

/**
 * @param {string[]} kinds
 * @returns {string[]}
 */
function clueTexts(kinds) {
  return kinds.map((kind) => TEXT[kind]);
}

module.exports = { Clues, KINDS, MIN_KINDS, clueTexts };

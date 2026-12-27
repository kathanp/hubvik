'use strict';

const { isIP } = require('node:net');
const { put } = require('./trust');

const DAY = 86_400_000;
const MAX_NAMES = 1024;

/**
 * Remembers where each device goes, by name when a DNS answer gave one.
 *
 * A place counts only after it was seen on several different days. Places first
 * seen shortly before a clear attack are dropped, and a device that attacked
 * teaches nothing for a while, so an attacker's server does not become normal.
 */
class Places {
  /**
   * @param {{ minDays: number, learnDays: number, maxDevices: number, maxPlaces: number, distrustMs: number }} limits
   */
  constructor(limits) {
    this.limits = limits;
    /** @type {Map<string, { since: number, distrustUntil: number, overflow: boolean, places: Map<string, { days: number, day: number, first: number }>, names: Map<string, string> }>} */
    this.devices = new Map();
  }

  /**
   * @param {any} event
   * @param {number} ts
   * @returns {void}
   */
  observe(event, ts) {
    if (event.type === 'dns') return this._name(event, ts);
    if (event.type !== 'flow' || event.direction !== 'out') return;
    if (typeof event.dstIp !== 'string' || isIP(event.dstIp) === 0) return;
    const row = this._device(event.device, ts);
    if (ts < row.distrustUntil) return;
    const place = row.names.get(event.dstIp) || event.dstIp;
    const day = Math.floor(ts / DAY);
    const known = row.places.get(place);
    if (known) {
      if (day > known.day) {
        known.day = day;
        known.days += 1;
      }
      return;
    }
    // When the list is full, stop learning. Dropping old places would let a
    // scan push the real ones out.
    if (row.places.size >= this.limits.maxPlaces) {
      row.overflow = true;
      return;
    }
    row.places.set(place, { days: 1, day, first: ts });
  }

  /**
   * A clear attack by this device.
   * @param {string} device
   * @param {number} ts
   * @returns {void}
   */
  distrust(device, ts) {
    const row = this._device(device, ts);
    row.distrustUntil = Math.max(row.distrustUntil, ts + this.limits.distrustMs);
    for (const [place, seen] of [...row.places]) {
      if (seen.first > ts - this.limits.distrustMs) row.places.delete(place);
    }
  }

  /**
   * @param {string} device
   * @param {number} now
   * @returns {{ device: string, ready: boolean, why: string, places: string[], ignored: string[] } | null}
   */
  suggest(device, now) {
    const row = this.devices.get(device);
    if (!row) return null;
    const { minDays, learnDays } = this.limits;
    const all = [...row.places].sort((a, b) => (a[0] < b[0] ? -1 : 1));
    const places = all.filter(([, seen]) => seen.days >= minDays).map(([place]) => place);
    const ignored = all.filter(([, seen]) => seen.days < minDays).map(([place]) => place);
    let why = '';
    if (now - row.since < learnDays * DAY) why = 'still-learning';
    else if (now < row.distrustUntil) why = 'attacked-recently';
    else if (row.overflow) why = 'too-many-places';
    else if (places.length === 0) why = 'no-regular-place';
    return { device, ready: why === '', why, places, ignored };
  }

  /**
   * @param {any} event
   * @param {number} ts
   */
  _name(event, ts) {
    if (typeof event.qname !== 'string' || !Array.isArray(event.answers)) return;
    const name = event.qname.toLowerCase().replace(/\.$/, '');
    if (!/^(?=.{1,253}$)[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})+$/.test(name)) return;
    const row = this._device(event.device, ts);
    for (const answer of event.answers.slice(0, 32)) {
      if (answer && typeof answer.value === 'string' && isIP(answer.value) !== 0) {
        put(row.names, answer.value, name, MAX_NAMES);
      }
    }
  }

  /**
   * @param {string} device
   * @param {number} ts
   */
  _device(device, ts) {
    let row = this.devices.get(device);
    if (!row) {
      row = {
        since: ts,
        distrustUntil: 0,
        overflow: false,
        places: new Map(),
        names: new Map(),
      };
      put(this.devices, device, row, this.limits.maxDevices);
    }
    return row;
  }
}

module.exports = { Places, DAY };

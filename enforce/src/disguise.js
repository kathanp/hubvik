'use strict';

const { remember } = require('./util');

const MAX_DEVICES = 2048;
const MAX_NAMES = 64;
/** Names that only two devices share before they count as the same one. */
const MIN_NAMES = 2;
/** Everything looks new right after a start. */
const SETTLE_MS = 10 * 60_000;
/** How long after it appears a device can still be recognized. */
const WINDOW_MS = 60 * 60_000;

/**
 * Notices when a blocked device seems to come back with a new hardware address.
 *
 * All of this must be true: the new device appeared during the block, the blocked
 * one has been silent since then, and the two share something no other device has.
 * That is its DHCP fingerprint, or at least two names it looks up.
 */
class Disguise {
  /**
   * @param {number} now
   */
  constructor(now) {
    this.since = now;
    /** @type {Map<string, { first: number, last: number, fingerprint: string | null, names: Set<string> }>} */
    this.devices = new Map();
  }

  /**
   * Read one event. True when it told something new about the device.
   * @param {any} event
   * @param {number} now
   * @returns {boolean}
   */
  observe(event, now) {
    let row = this.devices.get(event.device);
    if (!row) {
      row = { first: now, last: now, fingerprint: null, names: new Set() };
      remember(this.devices, event.device, row, MAX_DEVICES);
    }
    row.last = now;
    if (event.type === 'dhcp' && typeof event.fingerprint === 'string' && event.fingerprint) {
      row.fingerprint = event.fingerprint.slice(0, 256);
      return true;
    }
    if (event.type !== 'dns' || typeof event.qname !== 'string') return false;
    const name = event.qname.toLowerCase().slice(0, 253);
    if (row.names.has(name) || row.names.size >= MAX_NAMES) return false;
    row.names.add(name);
    return true;
  }

  /**
   * The blocked device that this one seems to be, or null.
   * @param {string} device
   * @param {{ device: string, approvedTs: number }[]} blocked
   * @param {number} now
   * @returns {string | null}
   */
  match(device, blocked, now) {
    const row = this.devices.get(device);
    if (!row || now - row.first > WINDOW_MS || row.first - this.since < SETTLE_MS) return null;
    for (const block of blocked) {
      const old = this.devices.get(block.device);
      if (!old || block.device === device) continue;
      if (row.first <= block.approvedTs || old.last >= row.first) continue;
      if (this._isAlike(device, row, block.device, old)) return block.device;
    }
    return null;
  }

  /**
   * @param {string} device
   * @param {any} row
   * @param {string} oldDevice
   * @param {any} old
   * @returns {boolean}
   */
  _isAlike(device, row, oldDevice, old) {
    const others = [...this.devices].filter(([id]) => id !== device && id !== oldDevice);
    if (
      row.fingerprint !== null &&
      row.fingerprint === old.fingerprint &&
      others.every(([, other]) => other.fingerprint !== row.fingerprint)
    ) {
      return true;
    }
    let shared = 0;
    for (const name of row.names) {
      if (old.names.has(name) && others.every(([, other]) => !other.names.has(name))) shared += 1;
    }
    return shared >= MIN_NAMES;
  }
}

module.exports = { Disguise };

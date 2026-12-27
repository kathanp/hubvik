'use strict';

const { normalizeIp } = require('./address');
const { isPrivate } = require('./places');
const { remember } = require('./util');

const WINDOW_MS = 60 * 60_000;
const MAX_DEVICES = 512;
const MAX_CONTACTS = 64;
const MAX_ADDRESSES = 1024;
/** DNS and time. Every device asks for these all day. */
const EVERYDAY_PORTS = new Set([53, 123]);

/**
 * Remembers which devices at home each device contacted in the last hour, so the
 * owner knows what to check after an attack.
 *
 * Only an address that belongs to a device that was seen counts. A scan tries many
 * empty addresses, and those would hide the real devices.
 */
class Contacts {
  constructor() {
    /** Who uses each home address. @type {Map<string, string>} */
    this.places = new Map();
    /** @type {Map<string, Map<string, number>>} */
    this.devices = new Map();
  }

  /**
   * @param {any} event
   * @param {number} now
   * @returns {void}
   */
  observe(event, now) {
    if (event.type !== 'flow' || (event.direction !== 'out' && event.direction !== 'lan')) return;
    const from = normalizeIp(event.srcIp);
    if (from && isPrivate(from)) remember(this.places, from.ip, event.device, MAX_ADDRESSES);
    const to = normalizeIp(event.dstIp);
    const other = to && this.places.get(to.ip);
    if (!other || other === event.device || EVERYDAY_PORTS.has(event.dstPort)) return;
    const row = this.devices.get(event.device) || new Map();
    remember(row, other, now, MAX_CONTACTS);
    remember(this.devices, event.device, row, MAX_DEVICES);
  }

  /**
   * Devices contacted in the last hour, newest first.
   * @param {string} device
   * @param {number} now
   * @returns {string[]}
   */
  of(device, now) {
    return [...(this.devices.get(device) || [])]
      .filter(([, ts]) => now - ts <= WINDOW_MS)
      .map(([other]) => other)
      .reverse();
  }
}

module.exports = { Contacts };

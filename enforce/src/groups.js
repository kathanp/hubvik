'use strict';

const { normalizeMac, normalizeIp } = require('./address');
const { isPrivate } = require('./places');
const { Leased, isDevice, FORBIDDEN } = require('./leased');
const { groupsScript, groupsTeardown, groupsExpected } = require('./groups-nft');
const { EnforceError, bad, person, remember, seconds, clip } = require('./util');

/** Defaults. SPEC 0.23 lists each one. */
const DEFAULTS = Object.freeze({ maxGroups: 16, maxDevices: 256, maxPairs: 4096 });
const MAX_ADDRESSES = 1024;

/**
 * Keeps groups of devices apart, for example cameras away from laptops, whether
 * or not there is an attack. A device may still answer when the other side calls.
 */
class Groups extends Leased {
  /**
   * @param {any} [opts]
   */
  constructor(opts = {}) {
    super(opts, DEFAULTS);
    this._sameNetwork = opts.sameNetwork === undefined ? false : opts.sameNetwork;
    if (typeof this._sameNetwork !== 'boolean') bad('sameNetwork must be a boolean');
    /** @type {Map<string, { devices: Map<string, string>, notTo: string[] }>} */
    this._groups = new Map();
    /** Where each device was last seen. @type {Map<string, { device: string, until: number }>} */
    this._addresses = new Map();
    const input = opts.groups === undefined ? {} : opts.groups;
    if (!input || typeof input !== 'object' || Array.isArray(input))
      bad('groups must be an object');
    const next = new Map();
    for (const [name, group] of Object.entries(input)) next.set(name, this._readGroup(name, group));
    this._use(next);
  }

  /**
   * Add or replace one group.
   * @param {string} name
   * @param {{ devices: string[], notTo?: string[] }} group
   * @param {{ by: string }} opts
   * @returns {Promise<{ script: string }>}
   */
  async setGroup(name, group, opts) {
    const by = person(opts);
    this._use(new Map(this._groups).set(name, this._readGroup(name, group)));
    this._note('group-set', null, by);
    return this._change();
  }

  /**
   * @param {string} name
   * @param {{ by: string }} opts
   * @returns {Promise<{ script: string }>}
   */
  async removeGroup(name, opts) {
    const by = person(opts);
    const next = new Map(this._groups);
    if (!next.delete(name)) throw new EnforceError('GROUP_NOT_FOUND', 'no group has that name');
    this._use(next);
    this._note('group-removed', null, by);
    return this._change();
  }

  /**
   * The current groups, in the shape of the `groups` option.
   * @returns {Record<string, { devices: string[], notTo: string[] }>}
   */
  groups() {
    return Object.fromEntries(
      [...this._groups].map(([name, row]) => [
        name,
        { devices: [...row.devices.keys()], notTo: [...row.notTo] },
      ]),
    );
  }

  /** @returns {{ dryRun: boolean, started: boolean, working: boolean }} */
  status() {
    return {
      dryRun: this._dryRun,
      started: this._started,
      working: this._started && this._applied === this._wanted,
    };
  }

  /**
   * Give it every event that the engine gets. It learns which address each device
   * has, and tells the owner when a device tries to reach another group.
   * @param {any} event
   * @returns {void}
   */
  observe(event) {
    if (!event || event.type !== 'flow' || !isDevice(event.device)) return;
    if (event.direction !== 'out' && event.direction !== 'lan') return;
    this._place(event.device, normalizeIp(event.srcIp));
    const to = normalizeIp(event.dstIp);
    const target = to && this._addresses.get(to.ip);
    if (!to || !target || !this._isApart(event.device, target.device)) return;
    this._note('group-call', event.device, null, to.ip);
    this._tell('group-call', event.device, false, `call|${event.device}`, (name) => {
      const what = `${name} tried to reach ${this._name(target.device)}, which its group may not do.`;
      return this._dryRun
        ? `Practice, nothing was changed. ${what}`
        : `${what} If you did not expect this, check ${name}.`;
    });
  }

  /**
   * Remember a private address of a device that others may not reach.
   * @param {string} device
   * @param {{ ip: string, family: 'ipv4' | 'ipv6' } | null} address
   */
  _place(device, address) {
    if (!address || !isPrivate(address)) return;
    if (this._protectedRanges.check(address.ip, address.family)) return;
    const before = this._addresses.get(address.ip);
    if (!this._isTarget(device)) {
      // The address moved to a device that nobody is kept from.
      if (before && this._addresses.delete(address.ip)) this._quietly(this._change());
      return;
    }
    const until = this._clock() + this._limits.addressMs;
    remember(this._addresses, address.ip, { device, until }, MAX_ADDRESSES);
    if (!before || before.device !== device) this._quietly(this._change());
  }

  /**
   * @param {string} device
   * @returns {boolean}
   */
  _isTarget(device) {
    for (const row of this._groups.values()) {
      if (row.notTo.some((name) => this._groups.get(name)?.devices.has(device))) return true;
    }
    return false;
  }

  /**
   * @param {string} from
   * @param {string} to
   * @returns {boolean}
   */
  _isApart(from, to) {
    if (from === to) return false;
    for (const row of this._groups.values()) {
      if (!row.devices.has(from)) continue;
      if (row.notTo.some((name) => this._groups.get(name)?.devices.has(to))) return true;
    }
    return false;
  }

  /**
   * @param {string} name
   * @param {any} group
   * @returns {{ devices: Map<string, string>, notTo: string[] }}
   */
  _readGroup(name, group) {
    if (typeof name !== 'string' || !/^[\w -]{1,32}$/.test(name) || FORBIDDEN.has(name)) {
      invalid(`a group name must be 1 to 32 letters, digits, spaces, _ or -: ${clip(name)}`);
    }
    if (!group || !Array.isArray(group.devices)) invalid(`group ${name} needs devices`);
    const notTo = group.notTo === undefined ? [] : group.notTo;
    if (!Array.isArray(notTo) || notTo.some((row) => typeof row !== 'string')) {
      invalid(`group ${name}: notTo must be a list of group names`);
    }
    /** @type {Map<string, string>} */
    const devices = new Map();
    for (const device of group.devices) {
      const mac = isDevice(device) ? normalizeMac(this._macOf(device)) : null;
      if (!mac) return invalid(`group ${name} has a device with no known MAC: ${clip(device)}`);
      // Cutting the gateway off from a group would cut that group off from everything.
      if (this._protect.macs.has(mac)) invalid(`group ${name} holds the gateway`);
      if (notTo.length > 0 && this._protect.devices.has(device)) {
        invalid(`group ${name} would limit a protected device: ${clip(device)}`);
      }
      devices.set(device, mac);
    }
    return { devices, notTo: [...new Set(notTo)] };
  }

  /**
   * Check the groups together, then use them.
   * @param {Map<string, { devices: Map<string, string>, notTo: string[] }>} next
   */
  _use(next) {
    const { maxGroups, maxDevices, maxPairs } = this._limits;
    if (next.size > maxGroups) invalid('there are more than maxGroups groups');
    let devices = 0;
    for (const [name, row] of next) {
      devices += row.devices.size;
      for (const other of row.notTo) {
        if (!next.has(other)) invalid(`group ${name} names an unknown group: ${clip(other)}`);
      }
    }
    if (devices > maxDevices) invalid('the groups hold more than maxDevices devices');
    const before = this._groups;
    this._groups = next;
    if (this._view().apart.length > maxPairs) {
      this._groups = before;
      invalid('the groups make more than maxPairs pairs');
    }
  }

  /** @returns {{ apart: string[], apart4: string[], apart6: string[] }} */
  _view() {
    /** @type {Set<string>} */
    const apart = new Set();
    /** @type {Set<string>} */
    const apart4 = new Set();
    /** @type {Set<string>} */
    const apart6 = new Set();
    /** @type {Map<string, string[]>} */
    const placed = new Map();
    for (const [ip, row] of this._addresses) {
      placed.set(row.device, [...(placed.get(row.device) || []), ip]);
    }
    for (const row of this._groups.values()) {
      for (const [from, mac] of row.devices) {
        for (const name of row.notTo) {
          for (const [to, other] of this._groups.get(name)?.devices || []) {
            if (from === to || mac === other) continue;
            apart.add(`${mac} . ${other}`);
            for (const ip of placed.get(to) || []) {
              (ip.includes(':') ? apart6 : apart4).add(`${mac} . ${ip}`);
            }
          }
        }
      }
    }
    return { apart: [...apart], apart4: [...apart4], apart6: [...apart6] };
  }

  _script() {
    return groupsScript(this._view(), seconds(this._limits.leaseMs), this._sameNetwork);
  }

  _teardown() {
    return groupsTeardown(this._sameNetwork);
  }

  _expected() {
    return groupsExpected(this._view(), this._sameNetwork);
  }

  /** @param {number} now */
  _expire(now) {
    let dropped = false;
    for (const [ip, row] of [...this._addresses]) {
      if (row.until <= now) dropped = this._addresses.delete(ip);
    }
    return dropped;
  }
}

/**
 * @param {string} message
 * @returns {never}
 */
function invalid(message) {
  throw new EnforceError('GROUP_IS_INVALID', message);
}

/**
 * @param {any} [opts]
 * @returns {Groups}
 */
function createGroups(opts) {
  return new Groups(opts);
}

module.exports = { createGroups };

'use strict';

const { normalizeMac, normalizeIp, isNeverBlockable } = require('./address');
const { readPlaces, answersFor, mayOpen } = require('./places');
const { Leased, isDevice } = require('./leased');
const { Disguise } = require('./disguise');
const { fenceScript, fenceTeardown, fenceExpected } = require('./fence-nft');
const { EnforceError, bad, fn, strings, person, remember, seconds } = require('./util');

/** Defaults. SPEC 0.23 lists each one. */
const DEFAULTS = Object.freeze({
  maxFenced: 64,
  maxPlaces: 128,
  maxAddresses: 256,
  maxWaiting: 64,
  maxKnown: 4096,
});

/**
 * Lets a device reach only the places a person allowed, and holds a device that
 * nobody has seen before.
 */
class Fence extends Leased {
  /**
   * @param {any} [opts]
   */
  constructor(opts = {}) {
    super(opts, DEFAULTS);
    this._blocked = fn(opts.blocked, 'blocked', null);
    this._disguise = new Disguise(this._clock());
    this._newDevices = opts.newDevices === undefined ? 'off' : opts.newDevices;
    if (!['off', 'report', 'hold'].includes(this._newDevices)) {
      bad("newDevices must be 'off', 'report', or 'hold'");
    }
    if (this._newDevices !== 'off' && opts.known === undefined) {
      bad('newDevices needs known, the devices that are already yours');
    }
    /** @type {Map<string, true>} */
    this._known = new Map();
    for (const id of strings(opts.known, 'known')) {
      remember(this._known, id, true, this._limits.maxKnown);
    }
    /** @type {Map<string, { mac: string, places: string[], ranges: import('node:net').BlockList, fixed: string[], by: string, ts: number, addresses: Map<string, number> }>} */
    this._fenced = new Map();
    /** @type {Map<string, { mac: string | null, ts: number, refused: boolean, like: string | null }>} */
    this._waiting = new Map();
  }

  /**
   * Give it every event that the engine gets. It learns the addresses of allowed
   * names from DNS answers, and notices new devices.
   * @param {any} event
   * @returns {void}
   */
  observe(event) {
    if (!event || typeof event !== 'object' || !isDevice(event.device)) return;
    const { device } = event;
    this._meet(device);
    this._recognize(device, event);
    const row = this._fenced.get(device);
    if (!row) return;
    if (event.type === 'dns') this._learn(row, event);
    else if (event.type === 'flow' && event.direction === 'out') this._check(device, row, event);
  }

  /**
   * Limit one device to these places. A place is an address, a CIDR range, a name,
   * or `*.name` for everything below a name. Calling it again replaces the list.
   * @param {string} device
   * @param {string[]} places
   * @param {{ by: string }} opts
   * @returns {Promise<{ script: string }>}
   */
  async allowOnly(device, places, opts) {
    const by = person(opts);
    const mac = this._reach(device);
    const row = this._readPlaces(mac, places, by, this._clock());
    for (const [id, other] of this._fenced) {
      if (id !== device && other.mac === mac) {
        throw new EnforceError('MAC_IS_SHARED', 'another limited device has the same MAC');
      }
    }
    if (!this._fenced.has(device) && this._fenced.size >= this._limits.maxFenced) {
      throw new EnforceError('TOO_MANY_FENCED', 'maxFenced devices are already limited');
    }
    const before = this._fenced.get(device);
    if (before) {
      // Addresses of names that stay on the list keep working.
      for (const [ip, until] of before.addresses) row.addresses.set(ip, until);
      if (before.places.some((place) => !row.places.includes(place))) row.addresses.clear();
    }
    this._fenced.set(device, row);
    this._note('fenced', device, by);
    return this._change();
  }

  /**
   * Give a device its full connection back.
   * @param {string} device
   * @param {{ by: string }} opts
   * @returns {Promise<{ script: string }>}
   */
  async allowAll(device, opts) {
    const by = person(opts);
    if (!this._fenced.delete(device)) {
      throw new EnforceError('DEVICE_NOT_FOUND', 'that device is not limited');
    }
    this._note('unfenced', device, by);
    return this._change();
  }

  /**
   * A new device is yours.
   * @param {string} device
   * @param {{ by: string }} opts
   * @returns {Promise<{ script: string }>}
   */
  async welcome(device, opts) {
    const by = person(opts);
    if (!this._waiting.delete(device)) {
      throw new EnforceError('DEVICE_NOT_FOUND', 'that device is not waiting');
    }
    remember(this._known, device, true, this._limits.maxKnown);
    this._note('welcomed', device, by);
    return this._change();
  }

  /**
   * A new device is not yours. It stays without a connection until `welcome`.
   * @param {string} device
   * @param {{ by: string }} opts
   * @returns {Promise<{ script: string }>}
   */
  async refuse(device, opts) {
    const by = person(opts);
    const row = this._waiting.get(device);
    if (!row) throw new EnforceError('DEVICE_NOT_FOUND', 'that device is not waiting');
    row.refused = true;
    this._note('refused', device, by);
    return this._change();
  }

  /** @returns {{ device: string, places: string[], by: string, ts: number }[]} */
  fenced() {
    return [...this._fenced].map(([device, row]) => ({
      device,
      places: [...row.places],
      by: row.by,
      ts: row.ts,
    }));
  }

  /** @returns {{ device: string, ts: number, refused: boolean, held: boolean, like: string | null }[]} */
  waiting() {
    return [...this._waiting].map(([device, row]) => ({
      device,
      ts: row.ts,
      refused: row.refused,
      held: this._isHeld(row),
      like: row.like,
    }));
  }

  /** @returns {{ dryRun: boolean, started: boolean, newDevices: string, working: boolean }} */
  status() {
    return {
      dryRun: this._dryRun,
      started: this._started,
      newDevices: this._newDevices,
      working: this._started && this._applied === this._wanted,
    };
  }

  /** @returns {any} */
  checkpoint() {
    return {
      v: 1,
      dryRun: this._dryRun,
      known: [...this._known.keys()],
      waiting: [...this._waiting].map(([id, row]) => [id, row.ts, row.refused, row.like]),
      fenced: [...this._fenced].map(([id, row]) => [
        id,
        row.mac,
        [...row.places],
        row.by,
        row.ts,
        [...row.addresses],
      ]),
    };
  }

  /**
   * Load a checkpoint before start(). One bad row rejects the whole document.
   * @param {any} data
   * @returns {void}
   */
  restore(data) {
    if (this._started) throw new EnforceError('RESTORE_AFTER_START', 'restore() before start()');
    const need = (/** @type {unknown} */ ok) => {
      if (!ok) throw new EnforceError('CHECKPOINT_IS_INVALID', 'the fence checkpoint is invalid');
    };
    need(data && data.v === 1 && typeof data.dryRun === 'boolean');
    for (const [list, max] of [
      [data.known, this._limits.maxKnown],
      [data.waiting, this._limits.maxWaiting],
      [data.fenced, this._limits.maxFenced],
    ]) {
      need(Array.isArray(list) && list.length <= max);
    }
    need(data.known.every(isDevice));
    /** @type {typeof this._waiting} */
    const waiting = new Map();
    for (const row of data.waiting) {
      need(Array.isArray(row) && row.length === 4 && isDevice(row[0]) && Number.isFinite(row[1]));
      need(typeof row[2] === 'boolean' && (row[3] === null || isDevice(row[3])));
      const mac = normalizeMac(this._macOf(row[0]));
      waiting.set(row[0], { mac, ts: row[1], refused: row[2], like: row[3] });
    }
    /** @type {typeof this._fenced} */
    const fenced = new Map();
    const latest = this._clock() + this._limits.addressMs;
    for (const raw of data.fenced) {
      need(Array.isArray(raw) && raw.length === 6 && isDevice(raw[0]) && Number.isFinite(raw[4]));
      const [device, mac, places, by, ts, addresses] = raw;
      need(normalizeMac(mac) === mac && Array.isArray(addresses));
      need(!this._protect.macs.has(mac) && !this._protect.devices.has(device));
      need(addresses.length <= this._limits.maxAddresses);
      let row;
      try {
        row = this._readPlaces(mac, places, person({ by }), ts);
      } catch {
        need(false);
      }
      const next = /** @type {NonNullable<typeof row>} */ (row);
      for (const pair of addresses) {
        need(Array.isArray(pair) && Number.isFinite(pair[1]) && pair[1] <= latest);
        const address = normalizeIp(pair[0]);
        need(address && address.ip === pair[0] && mayOpen(address));
        next.addresses.set(pair[0], pair[1]);
      }
      need(![...fenced.values()].some((other) => other.mac === mac) && !fenced.has(device));
      fenced.set(device, next);
    }
    for (const id of data.known) remember(this._known, id, true, this._limits.maxKnown);
    // Practice answers never cut a device off for real.
    if (data.dryRun !== this._dryRun) return;
    this._waiting = waiting;
    this._fenced = fenced;
  }

  /**
   * @param {string} device
   * @returns {void}
   */
  _meet(device) {
    if (this._newDevices === 'off' || this._known.has(device) || this._waiting.has(device)) return;
    if (this._protect.devices.has(device)) return;
    const mac = normalizeMac(this._macOf(device));
    if (mac && this._protect.macs.has(mac)) return;
    const row = this._wait(device, mac, null);
    if (!row) return;
    this._note('new-device', device, null);
    const held = this._isHeld(row);
    this._tell('new-device', device, true, `new|${device}`, (name) => {
      if (!held) return `New device: ${name} joined your network. Is it yours?`;
      return this._dryRun
        ? `Practice, nothing was changed. New device: ${name} would have no internet until you say it is yours.`
        : `New device: ${name} has no internet until you say it is yours.`;
    });
    if (held) this._quietly(this._change());
  }

  /**
   * @param {string} device
   * @param {string | null} mac
   * @param {string | null} like
   */
  _wait(device, mac, like) {
    if (this._waiting.size >= this._limits.maxWaiting) {
      // Changing addresses can fake any number of devices. Tell once, hold no more.
      this._tell('new-device-limit', null, true, 'new-devices', () => {
        return 'Too many new devices appeared at once. The newest ones are not held. Check your network now.';
      });
      return null;
    }
    const row = { mac, ts: this._clock(), refused: false, like };
    this._waiting.set(device, row);
    return row;
  }

  /**
   * Hold a device that seems to be a blocked one with a new hardware address, and
   * ask the owner. It needs `blocked`, and works with every `newDevices` setting.
   * @param {string} device
   * @param {any} event
   * @returns {void}
   */
  _recognize(device, event) {
    if (!this._blocked) return;
    const now = this._clock();
    if (!this._disguise.observe(event, now) || this._known.has(device)) return;
    const waiting = this._waiting.get(device);
    if (waiting && (waiting.like || waiting.refused)) return;
    const mac = normalizeMac(this._macOf(device));
    if (!mac || this._protect.macs.has(mac) || this._protect.devices.has(device)) return;
    const blocked = this._blocked().filter(
      (/** @type {any} */ row) => row.action === 'isolate-device' && row.status === 'active',
    );
    const like = this._disguise.match(device, blocked, now);
    if (!like) return;
    if (waiting) waiting.like = like;
    else if (!this._wait(device, mac, like)) return;
    this._note('disguise', device, null);
    this._tell('disguise', device, true, `disguise|${device}`, (name) => {
      const what = `${name} looks like ${this._name(like)}, which is blocked, with a new hardware address.`;
      return this._dryRun
        ? `Practice, nothing was changed. ${what} It would have no internet until you say it is yours.`
        : `${what} It has no internet until you say it is yours.`;
    });
    this._quietly(this._change());
  }

  /**
   * @param {{ mac: string | null, refused: boolean, like: string | null }} row
   * @returns {boolean}
   */
  _isHeld(row) {
    return row.mac !== null && (row.refused || row.like !== null || this._newDevices === 'hold');
  }

  /**
   * Remember the addresses of an allowed name.
   * @param {any} row
   * @param {any} event
   */
  _learn(row, event) {
    const until = this._clock() + this._limits.addressMs;
    let changed = false;
    for (const ip of answersFor(row.places, event)) {
      if (!row.addresses.has(ip)) changed = true;
      remember(row.addresses, ip, until, this._limits.maxAddresses);
    }
    if (changed) this._quietly(this._change());
  }

  /**
   * Tell the owner when a limited device tries another place.
   * @param {string} device
   * @param {any} row
   * @param {any} event
   */
  _check(device, row, event) {
    const address = normalizeIp(event.dstIp);
    if (!address || isNeverBlockable(address)) return;
    if (row.addresses.has(address.ip) || row.ranges.check(address.ip, address.family)) return;
    this._note('outside', device, null, address.ip);
    this._tell('outside', device, false, `outside|${device}`, (name) => {
      const what = `${name} tried to reach ${address.ip}, which is not on its list.`;
      if (this._dryRun) return `Practice, nothing was changed. ${what} It would be stopped.`;
      return `${what} It was stopped. If the device stopped working, add the place or remove the limit.`;
    });
  }

  /**
   * The MAC of a device that may be limited.
   * @param {string} device
   * @returns {string}
   */
  _reach(device) {
    if (!isDevice(device)) {
      throw new EnforceError('DEVICE_NOT_FOUND', 'the device id is invalid');
    }
    const mac = normalizeMac(this._macOf(device));
    if (!mac) throw new EnforceError('MAC_IS_UNKNOWN', 'the device has no known MAC');
    if (this._protect.devices.has(device) || this._protect.macs.has(mac)) {
      throw new EnforceError('DEVICE_IS_PROTECTED', 'the device is on the protect list');
    }
    return mac;
  }

  /**
   * @param {string} mac
   * @param {any} places
   * @param {string} by
   * @param {number} ts
   */
  _readPlaces(mac, places, by, ts) {
    const read = readPlaces(places, this._limits.maxPlaces);
    return { mac, ...read, by, ts, addresses: new Map() };
  }

  /** @returns {string} */
  _script() {
    /** @type {[string, string][]} */
    const allow4 = [];
    /** @type {[string, string][]} */
    const allow6 = [];
    for (const row of this._fenced.values()) {
      const learned = [...row.addresses.keys()].filter((ip) => {
        return !row.ranges.check(ip, ip.includes(':') ? 'ipv6' : 'ipv4');
      });
      for (const place of [...row.fixed, ...learned]) {
        (place.includes(':') ? allow6 : allow4).push([row.mac, place]);
      }
    }
    return fenceScript({ ...this._macs(), allow4, allow6 }, seconds(this._limits.leaseMs));
  }

  /** @returns {{ fenced: string[], held: string[] }} */
  _macs() {
    const held = [...this._waiting.values()].filter((row) => this._isHeld(row));
    return {
      fenced: unique([...this._fenced.values()].map((row) => row.mac)),
      held: unique(held.map((row) => /** @type {string} */ (row.mac))),
    };
  }

  _teardown() {
    return fenceTeardown();
  }

  _expected() {
    return fenceExpected(this._macs());
  }

  /** @param {number} now */
  _expire(now) {
    let dropped = false;
    for (const row of this._fenced.values()) {
      for (const [ip, until] of [...row.addresses]) {
        if (until <= now) dropped = row.addresses.delete(ip);
      }
    }
    return dropped;
  }
}

/**
 * @param {string[]} list
 * @returns {string[]}
 */
function unique(list) {
  return [...new Set(list)];
}

/**
 * @param {any} [opts]
 * @returns {Fence}
 */
function createFence(opts) {
  return new Fence(opts);
}

module.exports = { createFence };

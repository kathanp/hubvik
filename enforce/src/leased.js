'use strict';

const { BlockList } = require('node:net');
const { readTables, isWhole } = require('./readback');
const {
  EnforceError,
  bad,
  fn,
  numbers,
  readProtect,
  person,
  remember,
  nameFor,
  callHost,
} = require('./util');

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** Options that every leased table has. SPEC 0.23 lists each one. */
const COMMON = Object.freeze({
  leaseMs: HOUR,
  addressMs: DAY,
  notifyMs: DAY,
  verifyMs: 60_000,
  auditCap: 1000,
  runTimeoutMs: 10_000,
});

const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * One firewall table that is replaced whole on every change.
 *
 * Every rule in the firewall runs out by itself after `leaseMs`. The host calls
 * `tick()` to renew it, so a crash frees the devices instead of locking them out.
 * A subclass says what the table holds.
 */
class Leased {
  /**
   * @param {any} opts
   * @param {Record<string, number>} defaults
   */
  constructor(opts, defaults) {
    if (!opts || typeof opts !== 'object') bad('options must be an object');
    this._dryRun = opts.dryRun === undefined ? true : opts.dryRun;
    if (typeof this._dryRun !== 'boolean') bad('dryRun must be a boolean');
    this._run = fn(opts.run, 'run', null);
    if (!this._dryRun && !this._run) bad('dryRun: false needs a run function');
    this._read = fn(opts.read, 'read', null);
    this._onNotify = fn(opts.onNotify, 'onNotify', () => {});
    this._onAudit = fn(opts.onAudit, 'onAudit', () => {});
    this._nameOf = fn(opts.nameOf, 'nameOf', (/** @type {string} */ device) => device);
    this._macOf = fn(opts.macOf, 'macOf', (/** @type {string} */ device) => device);
    this._clock = fn(opts.clock, 'clock', Date.now);
    this._limits = numbers(opts, { ...COMMON, ...defaults });
    if (this._limits.leaseMs < 60_000 || this._limits.leaseMs > DAY) {
      bad('leaseMs must be 1 minute to 24 hours');
    }
    this._protectedRanges = new BlockList();
    this._protect = readProtect(opts.protect, this._protectedRanges, this._dryRun);
    /** @type {Map<string, number>} */
    this._notified = new Map();
    /** @type {any[]} */
    this._audit = [];
    this._started = false;
    this._stops = 0;
    this._wanted = 0;
    this._applied = 0;
    this._renewTs = 0;
    this._verifiedTs = -Infinity;
    /** @type {Promise<unknown>} */
    this._tail = Promise.resolve();
  }

  /**
   * The script that replaces the table.
   * @returns {string}
   */
  _script() {
    throw new Error('not implemented');
  }

  /**
   * The script that removes the table.
   * @returns {string}
   */
  _teardown() {
    throw new Error('not implemented');
  }

  /**
   * What the kernel must hold now.
   * @returns {{ table: string, rules: number, sets: Record<string, string[]> }[]}
   */
  _expected() {
    throw new Error('not implemented');
  }

  /**
   * Forget learned addresses that are too old. True when one was dropped.
   * @param {number} now
   * @returns {boolean}
   */
  _expire(now) {
    return now < 0;
  }

  /**
   * @returns {Promise<{ script: string }>}
   */
  start() {
    this._started = true;
    this._note('started', null, null);
    return this._change();
  }

  /**
   * Remove every rule of this table. The lists are kept for the next start().
   * @param {{ by: string }} opts
   * @returns {Promise<void>}
   */
  async stop(opts) {
    const by = person(opts);
    this._started = false;
    this._stops += 1;
    this._note('stopped', null, by);
    await this._apply(this._teardown());
  }

  /**
   * Call this from a timer, about every 30 seconds. It renews the rules before
   * they run out, tries again after a failure, and reads the firewall back.
   * @returns {void}
   */
  tick() {
    if (!this._started) return;
    const now = this._clock();
    const dropped = this._expire(now);
    for (const [key, until] of [...this._notified]) if (until <= now) this._notified.delete(key);
    if (dropped || now >= this._renewTs || this._applied !== this._wanted) {
      this._quietly(this._change());
    }
    if (this._read && now - this._verifiedTs >= this._limits.verifyMs) this._quietly(this.verify());
  }

  /** Resolves when the work queued so far is done. */
  async settled() {
    await this._tail;
  }

  /** @returns {any[]} */
  audit() {
    return this._audit.map((row) => ({ ...row }));
  }

  /**
   * Read the table back from the firewall, and write it again when a part is gone.
   * Needs `read`. `checked` is false when there was nothing to check.
   * @returns {Promise<{ checked: boolean, ok: boolean, repaired: boolean }>}
   */
  verify() {
    return this._enqueue(async () => {
      if (!this._read || this._dryRun || !this._started || this._applied !== this._wanted) {
        return { checked: false, ok: true, repaired: false };
      }
      this._verifiedTs = this._clock();
      const stops = this._stops;
      try {
        if (await this._isInPlace()) {
          this._notified.delete('unread');
          return { checked: true, ok: true, repaired: false };
        }
        if (stops !== this._stops) return { checked: false, ok: true, repaired: false };
        this._wanted += 1;
        await this._write();
        if (!(await this._isInPlace())) {
          throw new EnforceError('READ_FAILED', 'the rules did not come back');
        }
      } catch {
        if (stops !== this._stops) return { checked: false, ok: true, repaired: false };
        this._note('check-failed', null, null);
        this._tell('check-failed', null, true, 'unread', () => {
          return 'hubvik could not confirm that its device limits are in the firewall. It will try again. Check the gateway now.';
        });
        return { checked: true, ok: false, repaired: false };
      }
      this._note('repaired', null, null);
      this._tell('repaired', null, true, 'repaired', () => {
        return 'Something removed the device limits of hubvik from the firewall. They were put back. Find out what changed the firewall.';
      });
      return { checked: true, ok: true, repaired: true };
    });
  }

  /** @returns {Promise<boolean>} */
  async _isInPlace() {
    const expected = this._expected();
    const names = expected.map((row) => row.table);
    const tables = await readTables(this._read, names, this._limits.runTimeoutMs);
    return expected.every((row, i) => {
      const table = tables[i];
      if (!isWhole(table, row.rules)) return false;
      return Object.entries(row.sets).every(([set, keys]) => {
        return keys.every((key) => table.sets.get(set)?.has(key));
      });
    });
  }

  /**
   * Put the current lists in the firewall. Changes that arrive together become one.
   * @returns {Promise<{ script: string }>}
   */
  _change() {
    this._wanted += 1;
    return this._enqueue(() => this._write());
  }

  /** @returns {Promise<{ script: string }>} */
  async _write() {
    const script = this._script();
    if (!this._started || this._applied === this._wanted) return { script };
    const wanted = this._wanted;
    const stops = this._stops;
    const now = this._clock();
    try {
      await this._apply(script);
    } catch (err) {
      this._note('apply-failed', null, null);
      this._tell('fence-failed', null, true, 'failed', () => {
        return 'The firewall command for device limits failed. hubvik will try again. Check the gateway now.';
      });
      throw err;
    }
    if (stops !== this._stops) await this._apply(this._teardown());
    this._applied = wanted;
    this._renewTs = now + Math.floor(this._limits.leaseMs / 2);
    this._notified.delete('failed');
    return { script };
  }

  /**
   * Run one task after the previous one, whether that one passed or failed.
   * @template T
   * @param {() => Promise<T>} task
   * @returns {Promise<T>}
   */
  _enqueue(task) {
    const next = this._tail.then(task);
    this._tail = next.catch(() => {});
    return next;
  }

  /**
   * @param {string} script
   * @returns {Promise<void>}
   */
  async _apply(script) {
    if (this._dryRun) return;
    await callHost(/** @type {any} */ (this._run), script, this._limits.runTimeoutMs);
  }

  /**
   * For work that no caller waits for. The failure was already reported.
   * @param {Promise<unknown>} work
   */
  _quietly(work) {
    work.catch(() => {});
  }

  /**
   * Send one message per `notifyMs` for the same key.
   * @param {string} kind
   * @param {string | null} device
   * @param {boolean} urgent
   * @param {string} key
   * @param {(name: string) => string} text
   */
  _tell(kind, device, urgent, key, text) {
    const now = this._clock();
    if ((this._notified.get(key) || 0) > now) return;
    remember(this._notified, key, now + this._limits.notifyMs, 512);
    const failed = () => this._note('notify-failed', device, null);
    try {
      const sent = this._onNotify({
        ts: now,
        kind,
        urgent,
        dryRun: this._dryRun,
        message: text(device === null ? '' : this._name(device)),
        device,
      });
      if (sent && typeof sent.then === 'function') sent.then(undefined, failed);
    } catch {
      failed();
    }
  }

  /**
   * @param {string} device
   * @returns {string}
   */
  _name(device) {
    return nameFor(this._nameOf, device);
  }

  /**
   * @param {string} event
   * @param {string | null} device
   * @param {string | null} by
   * @param {string} [address]
   */
  _note(event, device, by, address) {
    const entry = {
      ts: this._clock(),
      event,
      device,
      by,
      address: address || null,
      dryRun: this._dryRun,
    };
    this._audit.push(entry);
    if (this._audit.length > this._limits.auditCap) this._audit.shift();
    try {
      this._onAudit({ ...entry });
    } catch {
      // A broken log must not stop the firewall work.
    }
  }
}

/**
 * @param {unknown} id
 * @returns {id is string}
 */
function isDevice(id) {
  return typeof id === 'string' && id !== '' && id.length <= 256 && !FORBIDDEN.has(id);
}

module.exports = { Leased, isDevice, FORBIDDEN };

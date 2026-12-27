'use strict';

const { BlockList } = require('node:net');
const { actionFor, blamedAddress } = require('./playbook');
const { normalizeMac, normalizeIp, isNeverBlockable, addRange } = require('./address');
const { setupScript, teardownScript, addScript, removeScript } = require('./nft');

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** Defaults. SPEC 0.23 lists each one. */
const DEFAULTS = Object.freeze({
  ttlMs: 10 * MINUTE,
  maxTtlMs: DAY,
  pendingMs: HOUR,
  rejectMs: DAY,
  maxPending: 256,
  maxActive: 32,
  maxPerHour: 10,
  auditCap: 1000,
});

const MAX_TEXT = 256;

/** An error with a stable `code`. */
class EnforceError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {unknown} [cause]
   */
  constructor(code, message, cause) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = 'EnforceError';
    this.code = code;
  }
}

/**
 * Proposes temporary blocks from hubvik anomalies. A person approves each one.
 * The class never runs a command. The host passes `run`, which applies a script.
 */
class Enforcer {
  /**
   * @param {any} [opts]
   */
  constructor(opts = {}) {
    if (!opts || typeof opts !== 'object') bad('options must be an object');
    this._mode = opts.mode === undefined ? 'dry-run' : opts.mode;
    if (this._mode !== 'dry-run' && this._mode !== 'approve') {
      bad("mode must be 'dry-run' or 'approve'");
    }
    this._run = opts.run;
    if (this._mode === 'approve' && typeof this._run !== 'function') {
      bad('approve mode needs a run function');
    }
    this._clock = fn(opts.clock, 'clock', Date.now);
    this._macOf = fn(opts.macOf, 'macOf', (/** @type {string} */ device) => device);
    this._onAudit = fn(opts.onAudit, 'onAudit', null);
    /** @type {Record<string, number>} */
    this._limits = {};
    for (const [name, fallback] of Object.entries(DEFAULTS)) {
      const value = opts[name] === undefined ? fallback : opts[name];
      if (!Number.isSafeInteger(value) || value < 1) bad(`${name} must be a positive integer`);
      this._limits[name] = value;
    }
    if (this._limits.maxTtlMs > DAY) bad('maxTtlMs must be at most 24 hours');
    if (this._limits.ttlMs > this._limits.maxTtlMs) bad('ttlMs must be at most maxTtlMs');
    /** @type {Set<string>} */
    this._protectedDevices = new Set();
    /** @type {Set<string>} */
    this._protectedMacs = new Set();
    this._protectedRanges = new BlockList();
    this._readProtect(opts.protect);

    this._started = false;
    this._stops = 0;
    this._seq = 0;
    this._prefix = this._clock().toString(36);
    /** @type {Map<string, any>} */
    this._pending = new Map();
    /** @type {Map<string, any>} */
    this._active = new Map();
    /** @type {Map<string, number>} */
    this._rejected = new Map();
    /** @type {number[]} */
    this._approvals = [];
    /** @type {any[]} */
    this._audit = [];
    /** @type {Promise<unknown>} */
    this._tail = Promise.resolve();
  }

  /**
   * Read one anomaly. Returns a proposal, the existing one for the same target,
   * or null when there is nothing safe to propose. This never blocks anything.
   * @param {any} anomaly
   * @returns {any}
   */
  consider(anomaly) {
    if (!anomaly || typeof anomaly !== 'object' || anomaly.shadow === true) return null;
    const action = actionFor(anomaly.detector);
    if (!action || typeof anomaly.device !== 'string') return null;
    const now = this._sweep();
    const device = anomaly.device;
    if (this._protectedDevices.has(device)) return this._skip(anomaly, action, 'protected');
    const mac = normalizeMac(this._macOf(device));
    if (!mac) return this._skip(anomaly, action, 'no-mac');
    if (this._protectedMacs.has(mac)) return this._skip(anomaly, action, 'protected');

    let address = null;
    if (action === 'block-destination') {
      address = normalizeIp(blamedAddress(anomaly));
      if (!address) return this._skip(anomaly, action, 'no-address');
      if (this._isProtectedAddress(address)) return this._skip(anomaly, action, 'protected');
    }
    const key = keyOf(action, mac, address && address.ip);
    for (const row of [...this._pending.values(), ...this._active.values()]) {
      if (row.key !== key) continue;
      row.count += 1;
      return view(row);
    }
    if (this._rejected.has(key)) return null;
    if (this._pending.size >= this._limits.maxPending) {
      return this._skip(anomaly, action, 'pending-full');
    }
    // A box without a real-time clock can boot at the same time twice.
    do this._seq += 1;
    while (this._active.has(`${this._prefix}-${this._seq}`));
    const row = {
      key,
      id: `${this._prefix}-${this._seq}`,
      status: 'pending',
      action,
      device: clip(device),
      mac,
      address: address ? address.ip : null,
      family: address ? address.family : null,
      detector: anomaly.detector,
      severity: clip(anomaly.severity),
      actual: clip(anomaly.actual),
      expected: clip(anomaly.expected),
      anomalyId: clip(anomaly.id),
      summary: address
        ? `Stop ${clip(device)} from reaching ${address.ip}`
        : `Cut ${clip(device)} off from the internet and other routed networks`,
      count: 1,
      createdTs: now,
      expiresTs: now + this._limits.pendingMs,
      approvedBy: null,
      approvedTs: null,
    };
    this._pending.set(row.id, row);
    this._note('proposed', row, null);
    return view(row);
  }

  /**
   * Create the firewall table and put restored blocks back. In dry-run this
   * only returns the script.
   * @returns {Promise<{ script: string }>}
   */
  start() {
    return this._enqueue(async () => {
      const stops = this._stops;
      const now = this._sweep();
      for (const row of [...this._active.values()]) {
        if (row.status === 'unconfirmed') this._active.delete(row.id);
      }
      const blocks = [...this._active.values()].map((row) => ({
        target: row,
        seconds: seconds(row.expiresTs - now),
      }));
      const script = setupScript(blocks);
      if (this._mode === 'approve') {
        await this._apply(script);
        if (stops !== this._stops) {
          await this._apply(teardownScript());
          throw new EnforceError('ENFORCER_STOPPED', 'stop() was called during start()');
        }
      }
      this._started = true;
      this._note('started', null, null);
      return { script };
    });
  }

  /**
   * Apply one proposal for a limited time. `by` names the person who approved it.
   * In dry-run the script is returned and nothing is applied.
   * @param {string} id
   * @param {{ by: string, ttlMs?: number }} opts
   * @returns {Promise<any>}
   */
  approve(id, opts) {
    return this._enqueue(async () => {
      const by = person(opts);
      const ttlMs = opts.ttlMs === undefined ? this._limits.ttlMs : opts.ttlMs;
      if (!Number.isSafeInteger(ttlMs) || ttlMs < 1000 || ttlMs > this._limits.maxTtlMs) {
        throw new EnforceError('TTL_IS_INVALID', 'ttlMs must be 1000 to maxTtlMs');
      }
      if (!this._started) throw new EnforceError('ENFORCER_NOT_STARTED', 'call start() first');
      const now = this._sweep();
      const row = this._pending.get(id);
      if (!row) {
        throw new EnforceError('PROPOSAL_NOT_FOUND', 'no pending proposal has that id');
      }
      const script = addScript(row, seconds(ttlMs));
      if (this._mode === 'dry-run') {
        this._pending.delete(id);
        row.status = 'dry-run';
        this._note('dry-run', row, by);
        return { ...view(row), script };
      }
      if (this._active.size >= this._limits.maxActive) {
        throw new EnforceError('TOO_MANY_ACTIVE', 'maxActive blocks are already active');
      }
      if (this._approvals.length >= this._limits.maxPerHour) {
        throw new EnforceError('TOO_MANY_PER_HOUR', 'maxPerHour approvals were already used');
      }
      this._pending.delete(id);
      this._approvals.push(now);
      row.approvedBy = by;
      row.approvedTs = now;
      row.expiresTs = now + ttlMs;
      // Until run() returns, the block may or may not be in the firewall.
      row.status = 'unconfirmed';
      this._active.set(id, row);
      const stops = this._stops;
      try {
        await this._apply(script);
      } catch (err) {
        this._note('apply-failed', row, by);
        throw err;
      }
      if (stops !== this._stops) {
        throw new EnforceError('ENFORCER_STOPPED', 'stop() was called during approve()');
      }
      row.status = 'active';
      this._note('applied', row, by);
      return { ...view(row), script };
    });
  }

  /**
   * Refuse one proposal. The same target is not proposed again for `rejectMs`.
   * @param {string} id
   * @param {{ by: string }} opts
   * @returns {void}
   */
  reject(id, opts) {
    const by = person(opts);
    const now = this._sweep();
    const row = this._pending.get(id);
    if (!row) throw new EnforceError('PROPOSAL_NOT_FOUND', 'no pending proposal has that id');
    this._pending.delete(id);
    if (this._rejected.size >= this._limits.maxPending) {
      const oldest = this._rejected.keys().next().value;
      if (oldest !== undefined) this._rejected.delete(oldest);
    }
    this._rejected.set(row.key, now + this._limits.rejectMs);
    this._note('rejected', row, by);
  }

  /**
   * End one block early. On failure the block stays listed, so it can be retried.
   * @param {string} id
   * @param {{ by: string }} opts
   * @returns {Promise<void>}
   */
  undo(id, opts) {
    return this._enqueue(async () => {
      const by = person(opts);
      this._sweep();
      const row = this._active.get(id);
      if (!row) throw new EnforceError('BLOCK_NOT_FOUND', 'no active block has that id');
      if (!this._started) throw new EnforceError('ENFORCER_NOT_STARTED', 'call start() first');
      await this._apply(removeScript(row));
      this._active.delete(id);
      this._note('undone', row, by);
    });
  }

  /**
   * Kill switch. Removes the whole table and refuses approvals until start().
   * It does not wait for other work. When it fails, the blocks stay listed and
   * the kernel still ends each one on time.
   * @param {{ by: string }} opts
   * @returns {Promise<void>}
   */
  async stop(opts) {
    const by = person(opts);
    this._started = false;
    this._stops += 1;
    if (this._mode === 'approve') await this._apply(teardownScript());
    this._active.clear();
    this._note('stopped', null, by);
  }

  /** @returns {any[]} */
  pending() {
    this._sweep();
    return [...this._pending.values()].map(view);
  }

  /** @returns {any[]} */
  active() {
    this._sweep();
    return [...this._active.values()].map(view);
  }

  /** Newest entries last. @returns {any[]} */
  audit() {
    return this._audit.map((row) => ({ ...row }));
  }

  /**
   * Blocks that are still running, for a host to store across a restart.
   * @returns {{ v: 1, active: any[] }}
   */
  checkpoint() {
    this._sweep();
    const rows = [...this._active.values()].filter((row) => row.status === 'active');
    return { v: 1, active: rows.map(view) };
  }

  /**
   * Load a checkpoint before start(). Every row is checked again, including
   * against the current protect list. One bad row rejects the whole document.
   * @param {any} data
   * @returns {void}
   */
  restore(data) {
    if (this._started || this._active.size > 0) {
      throw new EnforceError('RESTORE_AFTER_START', 'restore() runs before start()');
    }
    if (!data || data.v !== 1 || !Array.isArray(data.active)) badCheckpoint();
    if (data.active.length > this._limits.maxActive) badCheckpoint();
    const now = this._clock();
    /** @type {Map<string, any>} */
    const next = new Map();
    for (const raw of data.active) {
      const row = this._readRow(raw, now);
      if (next.has(row.id)) badCheckpoint();
      next.set(row.id, row);
    }
    for (const row of next.values()) {
      if (row.expiresTs - now < 1000) continue;
      this._active.set(row.id, row);
      if (row.approvedTs > now - HOUR) this._approvals.push(row.approvedTs);
    }
  }

  /**
   * @param {any} raw
   * @param {number} now
   */
  _readRow(raw, now) {
    if (!raw || typeof raw !== 'object') badCheckpoint();
    const action = actionFor(raw.detector);
    const mac = normalizeMac(raw.mac);
    if (!action || action !== raw.action || !mac) badCheckpoint();
    const address = action === 'block-destination' ? normalizeIp(raw.address) : null;
    if (action === 'block-destination' && !address) badCheckpoint();
    for (const name of ['id', 'device', 'approvedBy']) {
      if (typeof raw[name] !== 'string' || raw[name].length === 0) badCheckpoint();
    }
    if (!Number.isFinite(raw.approvedTs) || raw.approvedTs > now) badCheckpoint();
    if (!Number.isFinite(raw.expiresTs)) badCheckpoint();
    if (raw.expiresTs - raw.approvedTs > this._limits.maxTtlMs) badCheckpoint();
    if (
      this._protectedDevices.has(raw.device) ||
      this._protectedMacs.has(/** @type {string} */ (mac)) ||
      (address && this._isProtectedAddress(address))
    ) {
      badCheckpoint();
    }
    const ip = address ? address.ip : null;
    return {
      key: keyOf(/** @type {string} */ (action), /** @type {string} */ (mac), ip),
      id: clip(raw.id),
      status: 'active',
      action,
      device: clip(raw.device),
      mac,
      address: ip,
      family: address ? address.family : null,
      detector: raw.detector,
      severity: clip(raw.severity),
      actual: clip(raw.actual),
      expected: clip(raw.expected),
      anomalyId: clip(raw.anomalyId),
      summary: clip(raw.summary),
      count: Number.isSafeInteger(raw.count) ? raw.count : 1,
      createdTs: Number.isFinite(raw.createdTs) ? raw.createdTs : raw.approvedTs,
      expiresTs: raw.expiresTs,
      approvedBy: clip(raw.approvedBy),
      approvedTs: raw.approvedTs,
    };
  }

  /**
   * @param {any} protect
   */
  _readProtect(protect) {
    const input = protect === undefined ? {} : protect;
    if (!input || typeof input !== 'object') bad('protect must be an object');
    this._protectedDevices = new Set(strings(input.devices, 'protect.devices'));
    for (const value of strings(input.macs, 'protect.macs')) {
      const mac = normalizeMac(value);
      if (!mac) return bad(`protect.macs has an invalid MAC: ${clip(value)}`);
      this._protectedMacs.add(mac);
    }
    for (const value of strings(input.addresses, 'protect.addresses')) {
      if (!addRange(this._protectedRanges, value)) {
        bad(`protect.addresses has an invalid address: ${clip(value)}`);
      }
    }
    if (this._mode === 'approve' && this._protectedMacs.size === 0) {
      bad('approve mode needs protect.macs with at least the gateway and upstream router');
    }
  }

  /**
   * @param {{ ip: string, family: 'ipv4' | 'ipv6' }} address
   * @returns {boolean}
   */
  _isProtectedAddress(address) {
    return isNeverBlockable(address) || this._protectedRanges.check(address.ip, address.family);
  }

  /**
   * Forget what has run out. The kernel ends the blocks by itself.
   * @returns {number} the time used
   */
  _sweep() {
    const now = this._clock();
    for (const row of [...this._pending.values()]) {
      if (row.expiresTs > now) continue;
      this._pending.delete(row.id);
      this._note('proposal-expired', row, null);
    }
    for (const row of [...this._active.values()]) {
      if (row.expiresTs > now) continue;
      this._active.delete(row.id);
      this._note('block-expired', row, null);
    }
    for (const [key, until] of [...this._rejected]) {
      if (until <= now) this._rejected.delete(key);
    }
    this._approvals = this._approvals.filter((ts) => ts > now - HOUR);
    return now;
  }

  /**
   * Run one task after the previous one, whether that one passed or failed.
   * @param {() => Promise<any>} task
   * @returns {Promise<any>}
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
    if (this._mode === 'dry-run') return;
    try {
      await this._run(script);
    } catch (err) {
      throw new EnforceError('RUN_FAILED', 'the run function failed', err);
    }
  }

  /**
   * @param {any} anomaly
   * @param {string} action
   * @param {string} reason
   * @returns {null}
   */
  _skip(anomaly, action, reason) {
    this._note('skipped', { ...anomaly, id: null, action, address: null }, null, reason);
    return null;
  }

  /**
   * @param {string} event
   * @param {any} row
   * @param {string | null} by
   * @param {string} [reason]
   * @returns {void}
   */
  _note(event, row, by, reason) {
    const entry = {
      ts: this._clock(),
      event,
      id: row ? row.id : null,
      action: row ? row.action : null,
      device: row ? clip(row.device) : null,
      address: row ? row.address : null,
      detector: row ? row.detector : null,
      by,
      reason: reason || null,
    };
    this._audit.push(entry);
    if (this._audit.length > this._limits.auditCap) this._audit.shift();
    if (!this._onAudit) return;
    try {
      this._onAudit({ ...entry });
    } catch {
      // A broken log must not stop an undo or the kill switch.
    }
  }
}

/**
 * @param {string} message
 * @returns {never}
 */
function bad(message) {
  throw new EnforceError('OPTIONS_ARE_INVALID', message);
}

/** @returns {never} */
function badCheckpoint() {
  throw new EnforceError('CHECKPOINT_IS_INVALID', 'the enforcer checkpoint is invalid');
}

/**
 * @param {unknown} value
 * @param {string} name
 * @param {any} fallback
 * @returns {any}
 */
function fn(value, name, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'function') bad(`${name} must be a function`);
  return value;
}

/**
 * @param {unknown} value
 * @param {string} name
 * @returns {string[]}
 */
function strings(value, name) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    bad(`${name} must be an array of strings`);
  }
  return /** @type {string[]} */ (value);
}

/**
 * @param {any} opts
 * @returns {string}
 */
function person(opts) {
  const by = opts && opts.by;
  if (typeof by !== 'string' || by.trim() === '' || by.length > 64) {
    throw new EnforceError('BY_IS_REQUIRED', 'by must name a person, 1 to 64 characters');
  }
  return by;
}

/**
 * @param {string} action
 * @param {string} mac
 * @param {string | null} ip
 */
function keyOf(action, mac, ip) {
  return `${action}|${mac}|${ip || ''}`;
}

/**
 * Whole seconds, rounded down so the kernel never outlasts the stated end.
 * @param {number} ms
 */
function seconds(ms) {
  return Math.max(1, Math.floor(ms / 1000));
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function clip(value) {
  return value === undefined || value === null ? '' : String(value).slice(0, MAX_TEXT);
}

/**
 * A copy without the internal key.
 * @param {any} row
 */
function view(row) {
  const copy = { ...row };
  delete copy.key;
  return copy;
}

/**
 * @param {any} [opts]
 * @returns {Enforcer}
 */
function createEnforcer(opts) {
  return new Enforcer(opts);
}

module.exports = { createEnforcer, EnforceError };

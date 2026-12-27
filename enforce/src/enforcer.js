'use strict';

const { BlockList } = require('node:net');
const { PLAYBOOK, playFor, blamedAddress } = require('./playbook');
const { normalizeMac, normalizeIp, isNeverBlockable } = require('./address');
const { readPlaces, answersFor, mayOpen } = require('./places');
const { readTables, isWhole } = require('./readback');
const { Contacts } = require('./contacts');
const {
  setupScript,
  teardownScript,
  addScript,
  removeScript,
  openScript,
  closeScript,
  expectedTables,
  element,
} = require('./nft');
const { blockedText, notBlockedText, endedText, pausedText } = require('./messages');
const {
  EnforceError,
  MAX_TEXT,
  bad,
  fn,
  numbers,
  strings,
  readProtect,
  person,
  isPerson,
  remember,
  seconds,
  clip,
  nameFor,
  callHost,
} = require('./util');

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
  strikeMs: DAY,
  notifyMs: HOUR,
  maxAutoDevices: 3,
  autoWindowMs: 10 * MINUTE,
  runTimeoutMs: 10_000,
  slowMs: 10 * MINUTE,
  slowPerSecond: 20,
  maxSlow: 16,
  verifyMs: MINUTE,
});

/** The kernel rounds times, so a block about to end is not called missing. */
const VERIFY_SLACK_MS = 5000;
const MAX_REPAIR_PLACES = 16;
const MAX_REPAIR_ADDRESSES = 64;
/** Devices named on one block, for the owner to check. */
const MAX_TOUCHED = 64;

/** Automatic block lengths: first time, again, and again after that. */
const AUTO_STEPS = Object.freeze([10 * MINUTE, HOUR, DAY]);

/**
 * Turns hubvik anomalies into temporary firewall blocks.
 *
 * In `auto` mode a clear attack is blocked at once and the owner is told after.
 * In `approve` mode a person approves each block. `dryRun` is on by default, and
 * then the same decisions are made and reported but the firewall is not touched.
 * The class never runs a command. The host passes `run`, which applies a script.
 */
class Enforcer {
  /**
   * @param {any} [opts]
   */
  constructor(opts = {}) {
    if (!opts || typeof opts !== 'object') bad('options must be an object');
    this._mode = opts.mode === undefined ? 'auto' : opts.mode;
    if (this._mode !== 'auto' && this._mode !== 'approve') bad("mode must be 'auto' or 'approve'");
    this._dryRun = opts.dryRun === undefined ? true : opts.dryRun;
    if (typeof this._dryRun !== 'boolean') bad('dryRun must be a boolean');
    this._run = fn(opts.run, 'run', null);
    if (!this._dryRun && !this._run) bad('dryRun: false needs a run function');
    this._read = fn(opts.read, 'read', null);
    this._onNotify = fn(opts.onNotify, 'onNotify', null);
    if (this._mode === 'auto' && !this._onNotify) {
      bad('auto mode needs onNotify, so the owner is told about every block');
    }
    this._nameOf = fn(opts.nameOf, 'nameOf', (/** @type {string} */ device) => device);
    this._clock = fn(opts.clock, 'clock', Date.now);
    this._macOf = fn(opts.macOf, 'macOf', (/** @type {string} */ device) => device);
    this._onAudit = fn(opts.onAudit, 'onAudit', null);
    this._limits = numbers(opts, DEFAULTS);
    if (this._limits.maxTtlMs > DAY) bad('maxTtlMs must be at most 24 hours');
    if (this._limits.ttlMs > this._limits.maxTtlMs) bad('ttlMs must be at most maxTtlMs');
    if (this._limits.slowMs > this._limits.maxTtlMs) bad('slowMs must be at most maxTtlMs');
    this._sameNetwork = opts.sameNetwork === undefined ? false : opts.sameNetwork;
    if (typeof this._sameNetwork !== 'boolean') bad('sameNetwork must be a boolean');
    this._watchAfter = opts.watchAfter === undefined ? false : opts.watchAfter;
    if (typeof this._watchAfter !== 'boolean') bad('watchAfter must be a boolean');
    this._wifi = fn(opts.wifi, 'wifi', null);
    this._contacts = new Contacts();
    /** MACs this package has put on the Wi-Fi deny list. @type {Set<string>} */
    this._offWifi = new Set();
    /** Detectors that lost automatic blocking until a person gives it back. @type {Set<string>} */
    this._askFirst = new Set();
    /** The same, for one device only. @type {Map<string, [string, string]>} */
    this._askFirstFor = new Map();
    /** Kinds of attack seen from each MAC. @type {Map<string, Map<string, number>>} */
    this._kinds = new Map();
    /** @type {number[]} */
    this._steps = [];
    /** @type {Set<string>} */
    this._autoDetectors = new Set();
    this._readAuto(opts);
    this._protectedRanges = new BlockList();
    const kept = readProtect(opts.protect, this._protectedRanges, this._dryRun);
    this._protectedDevices = kept.devices;
    this._protectedMacs = kept.macs;

    this._started = false;
    this._paused = false;
    this._windowFrom = -Infinity;
    this._stops = 0;
    this._verifiedTs = -Infinity;
    this._seq = 0;
    this._prefix = this._clock().toString(36);
    /** @type {Map<string, any>} */
    this._pending = new Map();
    /** @type {Map<string, any>} */
    this._active = new Map();
    /** Target and detector pairs a person undid or rejected. @type {Map<string, number>} */
    this._quiet = new Map();
    /** @type {Map<string, { level: number, until: number }>} */
    this._strikes = new Map();
    /** @type {Map<string, number>} */
    this._notified = new Map();
    /** @type {{ ts: number, mac: string }[]} */
    this._autos = [];
    /** @type {number[]} */
    this._approvals = [];
    /** @type {any[]} */
    this._audit = [];
    /** @type {Promise<unknown>} */
    this._tail = Promise.resolve();
  }

  /**
   * Read one anomaly. Returns the proposal for its target, or null when there is
   * nothing that can be blocked. In `auto` mode a clear attack is then blocked
   * with no further call.
   * @param {any} anomaly
   * @returns {any}
   */
  consider(anomaly) {
    if (!anomaly || typeof anomaly !== 'object' || anomaly.shadow === true) return null;
    const play = playFor(anomaly.detector);
    if (!play || typeof anomaly.device !== 'string') return null;
    const now = this._sweep();
    const { action } = play;
    const { device, detector } = anomaly;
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
    const quiet = this._quiet.has(`${key}|${detector}`);
    if (!quiet && action !== 'slow-device') this._addKind(mac, detector, device, now);
    for (const row of [...this._pending.values(), ...this._active.values()]) {
      if (row.key !== key) continue;
      row.count += 1;
      // A reason a person already refused must not turn this row into a block.
      if (quiet) return view(row);
      if (!row.reasons.includes(detector)) row.reasons.push(detector);
      this._tryAuto(row);
      return view(row);
    }
    if (quiet) return this._skip(anomaly, action, 'quiet');
    if (this._pending.size >= this._limits.maxPending) {
      return this._skip(anomaly, action, 'pending-full');
    }
    const row = {
      key,
      id: this._newId(),
      status: 'pending',
      dryRun: this._dryRun,
      automatic: false,
      action,
      device: clip(device),
      mac,
      address: address ? address.ip : null,
      family: address ? address.family : null,
      detector,
      reasons: [detector],
      severity: clip(anomaly.severity),
      actual: clip(anomaly.actual),
      expected: clip(anomaly.expected),
      anomalyId: clip(anomaly.id),
      summary: summaryOf(action, this._name(device), address && address.ip),
      count: 1,
      createdTs: now,
      expiresTs: now + this._limits.pendingMs,
      approvedBy: null,
      approvedTs: null,
      stopped: null,
      repair: null,
      touched: [],
      watch: false,
      busy: false,
      seen: [],
      opened: new Set(),
    };
    this._pending.set(row.id, row);
    this._note('proposed', row, null);
    this._tryAuto(row);
    return view(row);
  }

  /**
   * Give it every event that the engine gets. Repair mode learns the addresses of
   * the allowed names from DNS answers. Flows between devices at home tell the owner
   * which devices an attacker contacted.
   * @param {any} event
   * @returns {void}
   */
  observe(event) {
    if (!event || typeof event.device !== 'string' || event.device === '') return;
    this._contacts.observe(event, this._clock());
    if (event.type !== 'dns') return;
    for (const row of this._active.values()) {
      if (row.device !== event.device || !row.repair) continue;
      const fresh = answersFor(row.repair.places, event).filter((ip) => !row.opened.has(ip));
      if (fresh.length > 0) this._enqueue(() => this._open(row, fresh)).catch(() => {});
    }
  }

  /**
   * Let a blocked device reach only its maker's update servers, over web ports, so
   * it can be fixed. Everything else stays blocked. It ends with the block.
   * @param {string} id
   * @param {{ by: string, places: string[] }} opts names, `*.names`, or addresses
   * @returns {Promise<void>}
   */
  repair(id, opts) {
    return this._enqueue(async () => {
      const by = person(opts);
      this._sweep();
      const row = this._isolated(id);
      const { places, fixed } = readRepair(opts.places);
      await this._apply(closeScript(row.mac, [...row.opened], this._nft()));
      row.opened.clear();
      row.repair = { places, by };
      this._note('repair-opened', row, by);
      await this._open(row, fixed);
      await this._syncWifi();
    });
  }

  /**
   * End repair mode. The device stays blocked until its block ends.
   * @param {string} id
   * @param {{ by: string }} opts
   * @returns {Promise<void>}
   */
  endRepair(id, opts) {
    return this._enqueue(async () => {
      const by = person(opts);
      this._sweep();
      const row = this._isolated(id);
      await this._apply(closeScript(row.mac, [...row.opened], this._nft()));
      row.opened.clear();
      row.repair = null;
      this._note('repair-closed', row, by);
      await this._syncWifi();
    });
  }

  /**
   * Read the blocks back from the firewall, count what each one stopped, and write
   * them again when something removed them. Needs `read`. `checked` is false when
   * there was nothing to check. `tick` calls this every `verifyMs`.
   * @returns {Promise<{ checked: boolean, ok: boolean, repaired: boolean }>}
   */
  verify() {
    return this._enqueue(async () => {
      const nothing = { checked: false, ok: true, repaired: false };
      if (!this._read || this._dryRun || !this._started) return nothing;
      this._verifiedTs = this._sweep();
      const stops = this._stops;
      try {
        if (await this._isInPlace()) {
          this._notified.delete('check-failed');
          return { checked: true, ok: true, repaired: false };
        }
        if (stops !== this._stops) return nothing;
        await this._writeAll([...this._active.values()].filter((row) => row.status === 'active'));
        if (stops !== this._stops) await this._apply(teardownScript(this._nft()));
        if (stops !== this._stops) return nothing;
        if (!(await this._isInPlace())) {
          throw new EnforceError('READ_FAILED', 'the blocks did not come back');
        }
      } catch {
        if (stops !== this._stops) return nothing;
        this._note('check-failed', null, null);
        this._report('check-failed');
        return { checked: true, ok: false, repaired: false };
      }
      this._note('repaired', null, null);
      this._report('repaired');
      return { checked: true, ok: true, repaired: true };
    });
  }

  /**
   * Call this from a timer, about every 30 seconds. It reports blocks that ended,
   * retries automatic blocks that could not be applied, and reads the firewall back.
   * @returns {void}
   */
  tick() {
    const now = this._sweep();
    for (const row of [...this._pending.values(), ...this._active.values()]) this._tryAuto(row);
    if (this._started) this._queueWifi();
    if (this._read && now - this._verifiedTs >= this._limits.verifyMs) this.verify();
  }

  /**
   * Resolves when the work queued so far is done.
   * @returns {Promise<void>}
   */
  async settled() {
    await this._tail;
  }

  /**
   * Create the firewall table and put restored blocks back. With `dryRun` this
   * only returns the script.
   * @returns {Promise<{ script: string }>}
   */
  start() {
    return this._enqueue(async () => {
      const stops = this._stops;
      this._sweep();
      for (const row of [...this._active.values()]) {
        if (row.status === 'unconfirmed' && !row.automatic) this._active.delete(row.id);
      }
      const rows = [...this._active.values()];
      const script = await this._writeAll(rows);
      if (stops !== this._stops) {
        await this._apply(teardownScript(this._nft()));
        throw new EnforceError('ENFORCER_STOPPED', 'stop() was called during start()');
      }
      for (const row of rows) row.status = 'active';
      this._started = true;
      this._note('started', null, null);
      for (const row of this._pending.values()) this._tryAuto(row);
      this._queueWifi();
      return { script };
    });
  }

  /**
   * Apply one proposal for a limited time. `by` names the person who approved it.
   * This works in both modes. With `dryRun` the firewall is not touched.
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
      if (this._isFull(row)) {
        throw new EnforceError('TOO_MANY_ACTIVE', 'maxActive blocks are already active');
      }
      if (this._approvals.length >= this._limits.maxPerHour) {
        throw new EnforceError('TOO_MANY_PER_HOUR', 'maxPerHour approvals were already used');
      }
      this._approvals.push(now);
      const script = await this._commit(row, now, ttlMs, by);
      return { ...view(row), script };
    });
  }

  /**
   * Refuse one proposal. The same target is not blocked again for the
   * same reason for `rejectMs`.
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
    this._hush(row, now);
    this._note('rejected', row, by);
  }

  /**
   * End one block early. The same target is not blocked again for the same reason
   * for `rejectMs`. On failure the block stays listed, so undo can be retried.
   * @param {string} id
   * @param {{ by: string }} opts
   * @returns {Promise<void>}
   */
  undo(id, opts) {
    return this._enqueue(async () => {
      const by = person(opts);
      const now = this._sweep();
      const row = this._active.get(id);
      if (!row) throw new EnforceError('BLOCK_NOT_FOUND', 'no active block has that id');
      if (!this._started) throw new EnforceError('ENFORCER_NOT_STARTED', 'call start() first');
      await this._apply(
        removeScript(row, this._nft()) + closeScript(row.mac, [...row.opened], this._nft()),
      );
      this._active.delete(id);
      this._hush(row, now);
      this._kinds.delete(row.mac);
      this._note('undone', row, by);
      await this._syncWifi();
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
    // What was seen before a stop must not be blocked by itself after start().
    if (this._mode === 'auto') this._pending.clear();
    await this._apply(teardownScript(this._nft()));
    this._active.clear();
    this._note('stopped', null, by);
    await this._syncWifi();
  }

  /**
   * Turn automatic blocking on again after it paused itself.
   * @param {{ by: string }} opts
   * @returns {void}
   */
  resume(opts) {
    const by = person(opts);
    this._paused = false;
    this._windowFrom = this._clock();
    this._note('resumed', null, by);
    this.tick();
  }

  /**
   * Stop blocking for this detector with no person. It then waits for approval.
   * A learner may call this, because it only makes blocking more careful. With
   * `device` it is only for that device, and the others keep their protection.
   * @param {string} detector
   * @param {{ by: string, device?: string }} opts
   * @returns {void}
   */
  askFirst(detector, opts) {
    const by = person(opts);
    if (!playFor(detector)) throw new EnforceError('DETECTOR_IS_UNKNOWN', 'not in the playbook');
    if (opts.device !== undefined) {
      const pair = readPair([detector, opts.device]);
      if (!pair) throw new EnforceError('DEVICE_IS_INVALID', 'device must be a device id');
      const key = pair.join('|');
      if (this._askFirstFor.has(key)) return;
      remember(this._askFirstFor, key, pair, this._limits.maxPending);
      this._note('ask-first', aboutDevice(pair), by, detector);
      return;
    }
    if (this._askFirst.has(detector)) return;
    this._askFirst.add(detector);
    this._note('ask-first', null, by, detector);
  }

  /**
   * Give a detector its automatic blocking back, for all devices or for one.
   * @param {string} detector
   * @param {{ by: string, device?: string }} opts
   * @returns {void}
   */
  allowAuto(detector, opts) {
    const by = person(opts);
    if (opts.device !== undefined) {
      if (!this._askFirstFor.delete(`${detector}|${opts.device}`)) return;
      this._note('allow-auto', aboutDevice([detector, opts.device]), by, detector);
      this.tick();
      return;
    }
    if (!this._askFirst.delete(detector)) return;
    this._note('allow-auto', null, by, detector);
    this.tick();
  }

  /** @returns {{ mode: string, dryRun: boolean, started: boolean, paused: boolean, askFirst: string[], askFirstFor: { detector: string, device: string }[] }} */
  status() {
    return {
      mode: this._mode,
      dryRun: this._dryRun,
      started: this._started,
      paused: this._paused,
      askFirst: [...this._askFirst],
      askFirstFor: [...this._askFirstFor.values()].map(([detector, device]) => ({
        detector,
        device,
      })),
    };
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
   * What a host stores across a restart: running blocks, what a person undid, and
   * how often each attack came back.
   * @returns {any}
   */
  checkpoint() {
    this._sweep();
    const rows = [...this._active.values()].filter(
      (row) => row.status === 'active' || row.automatic,
    );
    return {
      v: 1,
      dryRun: this._dryRun,
      paused: this._paused,
      active: rows.map(view),
      quiet: [...this._quiet],
      strikes: [...this._strikes].map(([key, row]) => [key, row.level, row.until]),
      askFirst: [...this._askFirst],
      askFirstFor: [...this._askFirstFor.values()].map((pair) => [...pair]),
      offWifi: [...this._offWifi],
    };
  }

  /**
   * Load a checkpoint before start(). Every row is checked again, including
   * against the current protect list. One bad row rejects the whole document.
   * A dry-run checkpoint never becomes real blocks: it is ignored.
   * @param {any} data
   * @returns {void}
   */
  restore(data) {
    if (this._started || this._active.size > 0) {
      throw new EnforceError('RESTORE_AFTER_START', 'restore() runs before start()');
    }
    if (!data || data.v !== 1 || typeof data.dryRun !== 'boolean') badCheckpoint();
    if (typeof data.paused !== 'boolean') badCheckpoint();
    const room = this._limits.maxActive + this._limits.maxSlow;
    if (!Array.isArray(data.active) || data.active.length > room) badCheckpoint();
    for (const list of [data.askFirst, data.offWifi]) if (!Array.isArray(list)) badCheckpoint();
    if (data.askFirst.some((/** @type {any} */ id) => !playFor(id))) badCheckpoint();
    if (!Array.isArray(data.askFirstFor) || data.askFirstFor.length > this._limits.maxPending) {
      badCheckpoint();
    }
    const pairs = data.askFirstFor.map(readPair);
    if (pairs.includes(null)) badCheckpoint();
    if (data.offWifi.length > this._limits.maxActive * 2) badCheckpoint();
    if (data.offWifi.some((/** @type {any} */ mac) => normalizeMac(mac) !== mac)) badCheckpoint();
    const now = this._clock();
    const quiet = this._readTimed(data.quiet, 2, now + this._limits.rejectMs);
    const strikes = this._readTimed(data.strikes, 3, now + DAY + this._limits.strikeMs);
    /** @type {Map<string, any>} */
    const next = new Map();
    for (const raw of data.active) {
      const row = this._readRow(raw, now);
      if (next.has(row.id)) badCheckpoint();
      next.set(row.id, row);
    }
    const slow = [...next.values()].filter((row) => row.action === 'slow-device').length;
    if (slow > this._limits.maxSlow || next.size - slow > this._limits.maxActive) badCheckpoint();
    if (data.dryRun !== this._dryRun) return;
    this._paused = data.paused;
    for (const id of data.askFirst) this._askFirst.add(id);
    for (const pair of pairs) this._askFirstFor.set(pair.join('|'), pair);
    // start() takes devices off this list when their block ended while we were down.
    for (const mac of data.offWifi) this._offWifi.add(mac);
    for (const [key, until] of quiet) this._quiet.set(key, until);
    for (const [key, level, until] of strikes) this._strikes.set(key, { level, until });
    for (const row of next.values()) {
      if (row.expiresTs - now < 1000) continue;
      this._active.set(row.id, row);
      if (row.action === 'slow-device') continue;
      if (row.automatic) this._autos.push({ ts: row.approvedTs, mac: row.mac });
      else this._approvals.push(row.approvedTs);
    }
  }

  /**
   * Rows of [key, until] or [key, level, until].
   * @param {any} rows
   * @param {number} width
   * @param {number} latest
   * @returns {any[]}
   */
  _readTimed(rows, width, latest) {
    if (!Array.isArray(rows) || rows.length > this._limits.maxPending) badCheckpoint();
    for (const row of rows) {
      if (!Array.isArray(row) || row.length !== width) badCheckpoint();
      if (typeof row[0] !== 'string' || row[0].length > MAX_TEXT) badCheckpoint();
      const until = row[width - 1];
      if (!Number.isFinite(until) || until > latest) badCheckpoint();
      if (width === 3 && ![0, 1, 2].includes(row[1])) badCheckpoint();
    }
    return rows;
  }

  /**
   * @param {any} raw
   * @param {number} now
   */
  _readRow(raw, now) {
    if (!raw || typeof raw !== 'object') badCheckpoint();
    const play = playFor(raw.detector);
    const watch = raw.watch === true;
    if (watch && (!play || play.action !== 'isolate-device')) badCheckpoint();
    const action = watch ? 'slow-device' : play && play.action;
    const mac = normalizeMac(raw.mac);
    if (!action || action !== raw.action || !mac) badCheckpoint();
    const address = action === 'block-destination' ? normalizeIp(raw.address) : null;
    if (action === 'block-destination' && !address) badCheckpoint();
    for (const name of ['id', 'device']) {
      if (typeof raw[name] !== 'string' || raw[name].length === 0) badCheckpoint();
    }
    if (typeof raw.automatic !== 'boolean') badCheckpoint();
    if (raw.automatic ? raw.approvedBy !== null : !isPerson(raw.approvedBy)) badCheckpoint();
    if (!Array.isArray(raw.reasons) || !raw.reasons.includes(raw.detector)) badCheckpoint();
    if (new Set(raw.reasons).size !== raw.reasons.length) badCheckpoint();
    for (const id of raw.reasons) {
      const other = playFor(id);
      if (!other) badCheckpoint();
      const isWatched = watch && other?.action === 'isolate-device';
      if (other?.action !== action && !isWatched) badCheckpoint();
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
    if (
      !Array.isArray(raw.touched) ||
      raw.touched.length > MAX_TOUCHED ||
      raw.touched.some((/** @type {any} */ id) => typeof id !== 'string' || id.length > MAX_TEXT)
    ) {
      badCheckpoint();
    }
    const ip = address ? address.ip : null;
    return {
      key: keyOf(/** @type {string} */ (action), /** @type {string} */ (mac), ip),
      id: clip(raw.id),
      status: 'active',
      dryRun: this._dryRun,
      automatic: raw.automatic,
      action,
      device: clip(raw.device),
      mac,
      address: ip,
      family: address ? address.family : null,
      detector: raw.detector,
      reasons: [...raw.reasons],
      severity: clip(raw.severity),
      actual: clip(raw.actual),
      expected: clip(raw.expected),
      anomalyId: clip(raw.anomalyId),
      summary: clip(raw.summary),
      count: Number.isSafeInteger(raw.count) ? raw.count : 1,
      stopped: Number.isSafeInteger(raw.stopped) && raw.stopped >= 0 ? raw.stopped : null,
      repair: this._readRepairRow(raw.repair, action),
      touched: [...raw.touched],
      watch,
      createdTs: Number.isFinite(raw.createdTs) ? raw.createdTs : raw.approvedTs,
      expiresTs: raw.expiresTs,
      approvedBy: raw.approvedBy,
      approvedTs: raw.approvedTs,
      busy: false,
      seen: [],
      opened: new Set(),
    };
  }

  /**
   * The addresses of the names are learned again from new DNS answers.
   * @param {any} raw
   * @param {string | null} action
   */
  _readRepairRow(raw, action) {
    if (raw === null || raw === undefined) return null;
    if (action !== 'isolate-device' || !isPerson(raw.by)) badCheckpoint();
    try {
      return { places: readRepair(raw.places).places, by: raw.by };
    } catch {
      return badCheckpoint();
    }
  }

  /**
   * @param {string} id
   * @returns {any}
   */
  _isolated(id) {
    const row = this._active.get(id);
    if (!row || row.action !== 'isolate-device') {
      throw new EnforceError('BLOCK_NOT_FOUND', 'no device with that block is cut off');
    }
    if (!this._started) throw new EnforceError('ENFORCER_NOT_STARTED', 'call start() first');
    return row;
  }

  /**
   * Open addresses for a device in repair mode. Runs inside the queue.
   * @param {any} row
   * @param {string[]} addresses
   * @returns {Promise<void>}
   */
  async _open(row, addresses) {
    if (!this._started || this._active.get(row.id) !== row || !row.repair) return;
    const fresh = [...new Set(addresses)]
      .filter((ip) => !row.opened.has(ip))
      .slice(0, MAX_REPAIR_ADDRESSES - row.opened.size);
    const left = seconds(row.expiresTs - this._clock());
    if (fresh.length === 0) return;
    // Remember first. A call that times out may still have worked.
    for (const ip of fresh) row.opened.add(ip);
    try {
      await this._apply(openScript(row.mac, fresh, left, this._nft()));
    } catch (err) {
      this._note('apply-failed', row, null);
      throw err;
    }
  }

  /**
   * Replace the whole table with these blocks. Runs inside the queue.
   * @param {any[]} rows
   * @returns {Promise<string>}
   */
  async _writeAll(rows) {
    const now = this._clock();
    const left = (/** @type {any} */ row) => seconds(row.expiresTs - now);
    let script = setupScript(
      rows.map((row) => ({ target: row, seconds: left(row) })),
      this._nft(),
    );
    for (const row of rows) {
      if (row.repair) {
        const { fixed } = readRepair(row.repair.places);
        for (const ip of fixed) row.opened.add(ip);
      }
      script += openScript(row.mac, [...row.opened], left(row), this._nft());
    }
    await this._apply(script);
    // The new table counts from zero.
    for (const row of rows) row.seen = [];
    return script;
  }

  /**
   * Compare the kernel with what it should hold, and add up the packet counts.
   * @returns {Promise<boolean>}
   */
  async _isInPlace() {
    const expected = expectedTables(this._nft());
    const names = expected.map((item) => item.table);
    const tables = await readTables(
      /** @type {any} */ (this._read),
      names,
      this._limits.runTimeoutMs,
    );
    const now = this._clock();
    let ok = expected.every((item, i) => isWhole(tables[i], item.rules));
    /** @type {Set<string>} */
    const mine = new Set();
    for (const row of this._active.values()) {
      const { set, key } = element(row);
      mine.add(`${set}|${key}`);
      const holders = row.action === 'slow-device' ? tables.slice(0, 1) : tables;
      const found = holders.map((table) => table?.sets.get(set)?.get(key));
      if (row.status !== 'active') continue;
      if (found.some((item) => !item) && row.expiresTs - now > VERIFY_SLACK_MS) ok = false;
      if (row.action === 'slow-device') continue;
      // Each table counts alone, and a new element counts from zero.
      found.forEach((item, i) => {
        const packets = item ? item.packets : 0;
        const before = row.seen[i] || 0;
        row.stopped = (row.stopped || 0) + (packets < before ? packets : packets - before);
        row.seen[i] = packets;
      });
    }
    // A block that nobody here made has no owner to undo it.
    for (const table of tables) {
      for (const set of ['isolated', 'pair4', 'pair6', 'slowed']) {
        for (const [key, item] of table?.sets.get(set) || []) {
          if (!mine.has(`${set}|${key}`) && item.expires * 1000 > VERIFY_SLACK_MS) ok = false;
        }
      }
    }
    return ok;
  }

  /**
   * Tell the owner about the firewall itself, in both modes, once per `notifyMs`.
   * @param {'repaired' | 'check-failed'} kind
   * @returns {void}
   */
  _report(kind) {
    if (!this._onNotify || this._notified.has(kind)) return;
    remember(this._notified, kind, this._clock() + this._limits.notifyMs, this._limits.maxPending);
    this._send(null, kind, true, null, CHECK_TEXT[kind]);
  }

  /**
   * @param {any} opts
   */
  _readAuto(opts) {
    const steps = opts.autoSteps === undefined ? AUTO_STEPS : opts.autoSteps;
    if (!Array.isArray(steps) || steps.length !== 3) bad('autoSteps must be three block lengths');
    steps.forEach((/** @type {number} */ ms, /** @type {number} */ i) => {
      if (!Number.isSafeInteger(ms) || ms < 1000 || ms > DAY || (i > 0 && ms < steps[i - 1])) {
        bad('autoSteps must rise from at least 1 second to at most 24 hours');
      }
    });
    this._steps = steps.map((/** @type {number} */ ms) => Math.min(ms, this._limits.maxTtlMs));
    const ids = strings(opts.autoDetectors, 'autoDetectors');
    for (const id of ids) {
      if (!playFor(id)) bad(`autoDetectors has an id that cannot be blocked: ${clip(id)}`);
      this._autoDetectors.add(id);
    }
    if (opts.autoDetectors !== undefined) return;
    for (const [id, play] of Object.entries(PLAYBOOK)) if (play.auto) this._autoDetectors.add(id);
  }

  /**
   * Queue the automatic decision for one row, at most once at a time.
   * @param {any} row
   * @returns {void}
   */
  _tryAuto(row) {
    if (this._mode !== 'auto' || row.busy || row.status === 'active') return;
    if (row.status === 'unconfirmed' && !row.automatic) return;
    row.busy = true;
    this._enqueue(() => this._autoStep(row))
      .catch(() => {
        // _autoStep already told the owner. A stop() needs no message.
      })
      .finally(() => {
        row.busy = false;
      });
  }

  /**
   * Block one target now, or tell the owner why it was not blocked.
   * @param {any} row
   * @returns {Promise<void>}
   */
  async _autoStep(row) {
    const now = this._sweep();
    const retry = this._active.get(row.id) === row;
    if (!retry && this._pending.get(row.id) !== row) return;
    const may = (/** @type {string} */ id) =>
      this._autoDetectors.has(id) && !this._asksFirst(id, row.device);
    if (!row.reasons.some(may)) {
      return this._hold(row, 'not-automatic');
    }
    if (!this._started) return this._hold(row, 'not-started');
    let ms = row.expiresTs - now;
    let again = false;
    let kinds = 1;
    if (!retry) {
      const refusal = this._autoLimit(row, now);
      if (refusal) return this._hold(row, refusal);
      row.automatic = true;
      if (row.action === 'slow-device') ms = this._limits.slowMs;
    }
    if (!retry && row.action !== 'slow-device') {
      const strike = this._strikes.get(row.key);
      const first = Math.max(
        ...row.reasons.map((/** @type {string} */ id) => playFor(id)?.firstStep ?? 0),
      );
      kinds = this._kindsOf(row.mac, now);
      const level = Math.min(
        2,
        Math.max(first, strike ? strike.level + 1 : 0) + (kinds > 1 ? 1 : 0),
      );
      again = strike !== undefined;
      ms = this._steps[level];
      const until = now + ms + this._limits.strikeMs;
      remember(this._strikes, row.key, { level, until }, this._limits.maxPending);
      this._autos.push({ ts: now, mac: row.mac });
    }
    try {
      await this._commit(row, now, ms, null);
    } catch (err) {
      if (/** @type {any} */ (err).code === 'RUN_FAILED') this._hold(row, 'run-failed');
      throw err;
    }
    const slow = row.action === 'slow-device';
    const touched = row.touched.map((/** @type {string} */ id) => this._name(id));
    const why = { again, kinds, touched };
    const text = blockedText(this._name(row.device), row, ms, why, this._dryRun);
    this._notify(row, slow ? 'slowed' : 'blocked', !slow, null, text);
  }

  /**
   * After a block ended, let the device back slowly instead of at full speed. The
   * attack may still be there. It is slowed, never blocked, and it ends by itself.
   * Runs inside the queue.
   * @param {any} old the block that ended
   * @returns {Promise<void>}
   */
  async _watch(old) {
    const now = this._clock();
    const key = keyOf('slow-device', old.mac, null);
    const rows = [...this._active.values()];
    // Attacked again already, or slowed for another reason.
    if (!this._started || rows.some((row) => row.key === key || row.key === old.key)) return;
    const row = {
      ...old,
      key,
      id: this._newId(),
      status: 'pending',
      action: 'slow-device',
      summary: summaryOf('slow-device', this._name(old.device), null),
      createdTs: now,
      stopped: null,
      repair: null,
      touched: [],
      watch: true,
      busy: false,
      seen: [],
      opened: new Set(),
    };
    if (!this._isFull(row)) await this._commit(row, now, this._limits.slowMs, null);
  }

  /** A box without a real-time clock can boot at the same time twice. @returns {string} */
  _newId() {
    do this._seq += 1;
    while (this._active.has(`${this._prefix}-${this._seq}`));
    return `${this._prefix}-${this._seq}`;
  }

  /**
   * @param {string} detector
   * @param {string} device
   * @returns {boolean}
   */
  _asksFirst(detector, device) {
    return this._askFirst.has(detector) || this._askFirstFor.has(`${detector}|${device}`);
  }

  /**
   * Remember a kind of attack that may block by itself. A detector that a person
   * does not trust must not make another block longer.
   * @param {string} mac
   * @param {string} detector
   * @param {string} device
   * @param {number} now
   * @returns {void}
   */
  _addKind(mac, detector, device, now) {
    if (!this._autoDetectors.has(detector) || this._asksFirst(detector, clip(device))) return;
    const row = this._kinds.get(mac) || new Map();
    row.set(detector, now);
    remember(this._kinds, mac, row, this._limits.maxPending);
  }

  /**
   * How many kinds of attack this MAC showed in the last hour.
   * @param {string} mac
   * @param {number} now
   * @returns {number}
   */
  _kindsOf(mac, now) {
    return [...(this._kinds.get(mac) || new Map()).values()].filter((ts) => now - ts < HOUR).length;
  }

  /**
   * Devices at home that this one contacted, without the gateway.
   * @param {any} row
   * @param {number} now
   * @returns {string[]}
   */
  _touchedBy(row, now) {
    return this._contacts
      .of(row.device, now)
      .filter((id) => !this._protectedMacs.has(normalizeMac(this._macOf(id)) || ''))
      .slice(0, MAX_TOUCHED)
      .map(clip);
  }

  /**
   * The limit that stops one more automatic block, if any. Too many different
   * devices in a short time pauses automatic blocking until a person resumes it.
   * @param {any} row
   * @param {number} now
   * @returns {string | null}
   */
  _autoLimit(row, now) {
    if (this._paused) return 'paused';
    if (this._isFull(row)) return 'too-many-active';
    if (row.action === 'slow-device') return null;
    if (this._autos.length >= this._limits.maxPerHour) return 'too-many-per-hour';
    const since = Math.max(now - this._limits.autoWindowMs, this._windowFrom);
    const macs = new Set(this._autos.filter((item) => item.ts > since).map((item) => item.mac));
    if (macs.has(row.mac) || macs.size < this._limits.maxAutoDevices) return null;
    this._paused = true;
    this._note('paused', null, null);
    this._notify(null, 'paused', true, null, pausedText(this._limits.maxAutoDevices));
    return 'paused';
  }

  /**
   * Slowed devices are counted apart, so they never use up the room for blocks.
   * @param {any} row
   * @returns {boolean}
   */
  _isFull(row) {
    const slow = row.action === 'slow-device';
    let count = 0;
    for (const other of this._active.values()) {
      if ((other.action === 'slow-device') === slow) count += 1;
    }
    return count >= (slow ? this._limits.maxSlow : this._limits.maxActive);
  }

  /** @returns {{ sameNetwork: boolean, slowPerSecond: number }} */
  _nft() {
    return { sameNetwork: this._sameNetwork, slowPerSecond: this._limits.slowPerSecond };
  }

  /** @returns {void} */
  _queueWifi() {
    if (this._wifi && !this._dryRun) this._enqueue(() => this._syncWifi());
  }

  /**
   * Make the Wi-Fi deny list match the active device blocks. The Wi-Fi program has
   * no timer of its own, so what is on the list is remembered and taken off here.
   * A failure is tried again by the next tick().
   * @returns {Promise<void>}
   */
  async _syncWifi() {
    if (!this._wifi || this._dryRun) return;
    const wanted = new Set();
    for (const row of this._active.values()) {
      // A device in repair mode needs its Wi-Fi.
      if (row.action === 'isolate-device' && row.status === 'active' && !row.repair) {
        wanted.add(row.mac);
      }
    }
    const ms = this._limits.runTimeoutMs;
    for (const mac of new Set([...wanted, ...this._offWifi])) {
      const on = wanted.has(mac);
      if (on && this._offWifi.has(mac)) continue;
      try {
        // Remember first. A call that times out may still have worked.
        if (on) this._offWifi.add(mac);
        await callHost(this._wifi, ['deny_acl', on ? 'ADD_MAC' : 'DEL_MAC', mac], ms);
        if (on) await callHost(this._wifi, ['deauthenticate', mac], ms);
        else this._offWifi.delete(mac);
        this._note(on ? 'wifi-off' : 'wifi-on', null, null, mac);
      } catch {
        this._note('wifi-failed', null, null, mac);
      }
    }
  }

  /**
   * Put one block in the firewall. Runs inside the queue.
   * @param {any} row
   * @param {number} now
   * @param {number} ms
   * @param {string | null} by null when the block is automatic
   * @returns {Promise<string>}
   */
  async _commit(row, now, ms, by) {
    const script = addScript(row, seconds(ms), this._nft());
    this._pending.delete(row.id);
    row.approvedBy = by;
    row.approvedTs = now;
    row.expiresTs = now + ms;
    if (row.action === 'isolate-device') row.touched = this._touchedBy(row, now);
    // Until run() returns, the block may or may not be in the firewall.
    row.status = 'unconfirmed';
    this._active.set(row.id, row);
    const stops = this._stops;
    try {
      await this._apply(script);
    } catch (err) {
      this._note('apply-failed', row, by);
      throw err;
    }
    if (stops !== this._stops) {
      throw new EnforceError('ENFORCER_STOPPED', 'stop() was called while a block was applied');
    }
    row.status = 'active';
    row.seen = [];
    this._note(row.watch ? 'watched' : 'applied', row, by);
    await this._syncWifi();
    return script;
  }

  /**
   * @param {any} row
   * @param {string} reason
   * @returns {void}
   */
  _hold(row, reason) {
    this._notifyNotBlocked(row, reason, this._limits.notifyMs);
  }

  /**
   * Stay quiet about this target for the reasons a person just saw.
   * @param {any} row
   * @param {number} now
   * @returns {void}
   */
  _hush(row, now) {
    for (const id of row.reasons) {
      remember(
        this._quiet,
        `${row.key}|${id}`,
        now + this._limits.rejectMs,
        this._limits.maxPending,
      );
    }
    this._strikes.delete(row.key);
  }

  /**
   * Tell the owner once per `everyMs`, so an attack does not send a message a minute.
   * @param {any} row
   * @param {string} reason
   * @param {number} everyMs
   * @returns {void}
   */
  _notifyNotBlocked(row, reason, everyMs) {
    if (this._mode !== 'auto') return;
    const key = `${row.device}|${row.detector}|${row.address || ''}|${reason}`;
    if (this._notified.has(key)) return;
    remember(this._notified, key, this._clock() + everyMs, this._limits.maxPending);
    const text = notBlockedText(this._name(row.device), row.detector, reason);
    const urgent = reason !== 'quiet' && row.action !== 'slow-device';
    this._notify(row, 'not-blocked', urgent, reason, text);
  }

  /**
   * @param {any} row
   * @param {string} kind
   * @param {boolean} urgent
   * @param {string | null} reason
   * @param {string} message
   * @returns {void}
   */
  _notify(row, kind, urgent, reason, message) {
    if (this._mode === 'auto') this._send(row, kind, urgent, reason, message);
  }

  /**
   * @param {any} row
   * @param {string} kind
   * @param {boolean} urgent
   * @param {string | null} reason
   * @param {string} message
   * @returns {void}
   */
  _send(row, kind, urgent, reason, message) {
    const failed = () => this._note('notify-failed', row, null, reason || undefined);
    const live = row && (this._active.has(row.id) || this._pending.has(row.id));
    try {
      const sent = this._onNotify({
        ts: this._clock(),
        kind,
        urgent,
        dryRun: this._dryRun,
        message,
        reason,
        id: live ? row.id : null,
        device: row ? clip(row.device) : null,
        detector: row ? row.detector : null,
        address: row ? row.address : null,
        untilTs: kind === 'blocked' || kind === 'slowed' ? row.expiresTs : null,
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
      if (row.status !== 'active') continue;
      const once = row.reasons.some((/** @type {string} */ id) => playFor(id)?.firstStep === 2);
      const watch =
        this._watchAfter && this._started && row.automatic && row.action === 'isolate-device';
      if (watch) this._enqueue(() => this._watch(row)).catch(() => {});
      const watchMs = watch ? this._limits.slowMs : 0;
      const text = endedText(this._name(row.device), row, !once, watchMs, this._dryRun);
      this._notify(row, 'ended', once && !this._dryRun, null, text);
    }
    for (const map of [this._quiet, this._notified]) {
      for (const [key, until] of [...map]) if (until <= now) map.delete(key);
    }
    for (const [key, strike] of [...this._strikes]) {
      if (strike.until <= now) this._strikes.delete(key);
    }
    this._approvals = this._approvals.filter((ts) => ts > now - HOUR);
    this._autos = this._autos.filter((item) => item.ts > now - HOUR);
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
    if (this._dryRun) return;
    await callHost(/** @type {any} */ (this._run), script, this._limits.runTimeoutMs);
  }

  /**
   * @param {any} anomaly
   * @param {string} action
   * @param {string} reason
   * @returns {null}
   */
  _skip(anomaly, action, reason) {
    const row = {
      device: anomaly.device,
      detector: anomaly.detector,
      id: null,
      action,
      address: null,
    };
    this._note('skipped', row, null, reason);
    const { rejectMs, notifyMs } = this._limits;
    this._notifyNotBlocked(row, reason, reason === 'quiet' ? rejectMs : notifyMs);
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
      reasons: row ? [...(row.reasons || [row.detector])] : [],
      by,
      reason: reason || null,
      packets: row && Number.isSafeInteger(row.stopped) ? row.stopped : null,
      dryRun: this._dryRun,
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

const CHECK_TEXT = Object.freeze({
  repaired:
    'Something removed the blocks of hubvik from the firewall. They were put back. ' +
    'Find out what changed the firewall.',
  'check-failed':
    'hubvik could not confirm that its blocks are in the firewall. It will try again. ' +
    'Check the gateway now.',
});

/**
 * Places for repair mode: names and public addresses, no ranges.
 * @param {any} places
 * @returns {{ places: string[], fixed: string[] }}
 */
function readRepair(places) {
  const read = readPlaces(places, MAX_REPAIR_PLACES);
  for (const place of read.fixed) {
    const address = normalizeIp(place);
    if (!address || !mayOpen(address)) {
      throw new EnforceError('PLACE_IS_INVALID', 'repair needs names or public addresses');
    }
  }
  return read;
}

/**
 * A detector that asks first for one device only.
 * @param {any} raw
 * @returns {[string, string] | null}
 */
function readPair(raw) {
  if (!Array.isArray(raw) || raw.length !== 2 || !playFor(raw[0])) return null;
  const device = raw[1];
  return typeof device === 'string' && device !== '' && device.length <= MAX_TEXT
    ? [raw[0], device]
    : null;
}

/**
 * What the audit log says about a choice for one device.
 * @param {[string, string]} pair
 */
function aboutDevice([detector, device]) {
  return { id: null, action: null, device, address: null, detector, reasons: [detector] };
}

/** @returns {never} */
function badCheckpoint() {
  throw new EnforceError('CHECKPOINT_IS_INVALID', 'the enforcer checkpoint is invalid');
}

/**
 * @param {string} action
 * @param {string} name
 * @param {string | null} address
 * @returns {string}
 */
function summaryOf(action, name, address) {
  if (action === 'slow-device') return `Slow ${name} down`;
  if (address) return `Stop ${name} from reaching ${address}`;
  return `Cut ${name} off from the internet and other routed networks`;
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
 * A copy without the internal fields.
 * @param {any} row
 */
function view(row) {
  const copy = { ...row, reasons: [...row.reasons], touched: [...row.touched] };
  for (const name of ['key', 'busy', 'seen', 'opened']) delete copy[name];
  if (row.repair) copy.repair = { places: [...row.repair.places], by: row.repair.by };
  return copy;
}

/**
 * @param {any} [opts]
 * @returns {Enforcer}
 */
function createEnforcer(opts) {
  return new Enforcer(opts);
}

module.exports = { createEnforcer };

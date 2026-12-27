'use strict';

const { Trust } = require('./trust');
const { Places, DAY } = require('./places');
const { Habits, KEEP_DAYS } = require('./habits');
const { oddOnes } = require('./twins');
const { Practice } = require('./readiness');
const { Clues, MIN_KINDS, clueTexts } = require('./clues');

/** Defaults. SPEC 0.23 lists each one. */
const DEFAULTS = Object.freeze({
  minWrong: 2,
  maxWrongShare: 0.2,
  minDays: 3,
  learnDays: 7,
  distrustMs: DAY,
  maxDevices: 512,
  maxPlaces: 256,
  amountFactor: 5,
  growthFactor: 3,
  minBytes: 10_000_000,
  readyDays: 7,
});

const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);

const IF_NOT = 'If you did not expect it, check the device.';
/** @type {Record<string, string>} */
const HABIT_TEXT = Object.freeze({
  amount: `{name} has already sent much more data today than on any of the last days. This may be an update or a backup. ${IF_NOT}`,
  hour: `{name} is active at an hour when it was never active before. ${IF_NOT}`,
  growth: `{name} slowly sends more and more. This week it sent much more each day than the week before. ${IF_NOT}`,
});

/** An error with a stable `code`. */
class LearnError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = 'LearnError';
    this.code = code;
  }
}

/**
 * Learns from what the owner answers and from normal traffic.
 *
 * It can only make blocking more careful: a detector that is often wrong starts
 * to ask first. Everything that blocks more is a suggestion for a person.
 */
class Learner {
  /**
   * @param {any} [opts]
   */
  constructor(opts = {}) {
    if (!opts || typeof opts !== 'object') bad('options must be an object');
    this._clock = opts.clock === undefined ? Date.now : opts.clock;
    if (typeof this._clock !== 'function') bad('clock must be a function');
    this._onAskFirst = opts.onAskFirst === undefined ? () => {} : opts.onAskFirst;
    if (typeof this._onAskFirst !== 'function') bad('onAskFirst must be a function');
    const given = (/** @type {string} */ name, /** @type {any} */ fallback) => {
      if (opts[name] === undefined) return fallback;
      if (typeof opts[name] !== 'function') bad(`${name} must be a function`);
      return opts[name];
    };
    this._onAskFirstFor = given('onAskFirstFor', null);
    this._onUnusual = given('onUnusual', () => {});
    this._nameOf = given('nameOf', (/** @type {string} */ device) => device);
    this._kindOf = given('kindOf', () => null);
    this._hourOf = given('hourOf', (/** @type {number} */ ts) => new Date(ts).getHours());
    /** @type {typeof DEFAULTS} */
    const limits = { ...DEFAULTS };
    for (const name of /** @type {(keyof typeof DEFAULTS)[]} */ (Object.keys(DEFAULTS))) {
      const value = opts[name] === undefined ? DEFAULTS[name] : opts[name];
      const whole = name !== 'maxWrongShare';
      if (whole ? !Number.isSafeInteger(value) || value < 1 : !(value > 0 && value <= 1)) {
        bad(`${name} is out of range`);
      }
      Object.assign(limits, { [name]: value });
    }
    this._limits = limits;
    this._trust = new Trust();
    this._places = new Places(limits);
    this._habits = new Habits({ ...limits, hourOf: this._hourOf });
    this._practice = new Practice();
    this._twinsDay = -1;
    /** @type {Set<string>} */
    this._asked = new Set();
    /** @type {Set<string>} */
    this._askedFor = new Set();
    this._clues = new Clues(limits.maxDevices);
  }

  /**
   * Pass this to `createEnforcer` as `onAudit`.
   * @param {any} entry
   * @returns {void}
   */
  onAudit(entry) {
    if (!entry) return;
    if (entry.event === 'started' && entry.id === null) {
      if (entry.dryRun === true) this._practice.start(entry.ts);
      else this._practice.active = false;
    }
    if (typeof entry.id !== 'string' || typeof entry.device !== 'string') return;
    if (entry.event === 'applied' && entry.dryRun === true && entry.action === 'slow-device') {
      this._practice.slowed += 1;
    }
    const reasons = Array.isArray(entry.reasons) ? entry.reasons.slice(0, 32) : [];
    if (reasons.length === 0 || entry.action === 'slow-device') return;
    if (entry.event === 'applied') {
      this._trust.block(entry.id, entry.device, reasons, entry.ts, entry.dryRun === true);
      // Someone looked and agreed.
      if (typeof entry.by === 'string') {
        this._trust.answer(entry.id, true);
        this._vote(entry.device, reasons, entry.ts, true);
      }
    } else if (entry.event === 'undone' || entry.event === 'rejected') {
      this._trust.answer(entry.id, false);
      this._vote(entry.device, reasons, entry.ts, false);
    }
  }

  /**
   * The owner says that one block was right.
   * @param {string} id
   * @param {{ by: string }} opts
   * @returns {void}
   */
  confirm(id, opts) {
    person(opts);
    const row = this._trust.blocks.get(id);
    if (!row) throw new LearnError('BLOCK_NOT_FOUND', 'no remembered block has that id');
    this._trust.answer(id, true);
    this._vote(row.device, row.reasons, row.ts, true);
  }

  /**
   * The owner says that one block was a mistake, also after it ended.
   * @param {string} id
   * @param {{ by: string }} opts
   * @returns {void}
   */
  deny(id, opts) {
    person(opts);
    const row = this._trust.blocks.get(id);
    if (!row) throw new LearnError('BLOCK_NOT_FOUND', 'no remembered block has that id');
    this._trust.answer(id, false);
    this._vote(row.device, row.reasons, row.ts, false);
  }

  /**
   * Remembered blocks that nobody answered, newest first.
   * @returns {{ id: string, device: string, reasons: string[], ts: number, practice: boolean }[]}
   */
  unanswered() {
    return [...this._trust.blocks]
      .filter(([, row]) => row.answer === null)
      .map(([id, { device, reasons, ts, practice }]) => ({
        id,
        device,
        reasons: [...reasons],
        ts,
        practice,
      }))
      .reverse();
  }

  /**
   * Whether practice mode went well enough to turn on real blocking. It is advice.
   * A person still turns blocking on.
   * @returns {any}
   */
  readiness() {
    const asks = new Set(this.askFirst());
    const pairs = new Set(this.askFirstFor().map((row) => `${row.detector}|${row.device}`));
    return this._practice.report(
      this._trust.blocks.values(),
      (id, device) => asks.has(id) || pairs.has(`${id}|${device}`),
      this._limits.readyDays,
    );
  }

  /**
   * How much a device normally sends, and at which hours it is active.
   * @param {string} device
   * @returns {any}
   */
  habits(device) {
    return this._habits.describe(device);
  }

  /**
   * Devices that act differently from all others of their kind. Needs `kindOf`.
   * @returns {any[]}
   */
  twins() {
    const now = this._clock();
    /** @type {Map<string, any[]>} */
    const kinds = new Map();
    for (const device of this._places.devices.keys()) {
      const kind = this._kindOf(device);
      if (!isName(kind)) continue;
      const seen = this._places.suggest(device, now);
      const habit = this._habits.describe(device);
      const row = {
        device,
        ready: seen !== null && seen.why !== 'still-learning' && habit !== null && habit.ready,
        places: seen ? seen.places : [],
        usualBytes: habit ? habit.usualBytes : 0,
      };
      kinds.set(kind, [...(kinds.get(kind) || []), row]);
    }
    return [...kinds].flatMap(([kind, rows]) => oddOnes(kind, rows, this._limits));
  }

  /**
   * Call this from a timer. Once a day it compares devices of the same kind.
   * @returns {void}
   */
  tick() {
    const day = Math.floor(this._clock() / DAY);
    if (day === this._twinsDay) return;
    this._twinsDay = day;
    for (const row of this.twins()) {
      const others = `the other ${row.compared} devices of the kind "${row.kind}"`;
      this._unusual(row.device, 'twin', (name) =>
        row.why === 'places'
          ? `${name} contacts ${row.places.slice(0, 3).join(', ')}, and ${others} do not. Check why it is different.`
          : `${name} sends much more data than ${others}. Check why it is different.`,
      );
    }
  }

  /**
   * Give it every event that the engine gets.
   * @param {any} event
   * @returns {void}
   */
  observe(event) {
    if (!event || typeof event !== 'object' || !isName(event.device)) return;
    const ts = Number.isFinite(event.ts) ? event.ts : this._clock();
    this._practice.seen(ts);
    const before = this._places.devices.get(event.device);
    if (before && ts < before.distrustUntil) return;
    this._places.observe(event, ts);
    for (const why of this._habits.observe(event, ts)) {
      this._unusual(event.device, why, (name) => HABIT_TEXT[why].replace('{name}', () => name));
    }
  }

  /**
   * Give it every anomaly. A hard rule means a clear attack.
   * @param {any} anomaly
   * @returns {void}
   */
  onAnomaly(anomaly) {
    if (!anomaly || anomaly.shadow === true) return;
    if (anomaly.hardRule !== true) {
      if (isName(anomaly.device)) this._addClue(anomaly.device, anomaly.detector, anomaly.ts);
      return;
    }
    // A bogon address is a setup matter more often than an attack.
    if (!isName(anomaly.device) || anomaly.detector === 'bogon-destination') return;
    const ts = Number.isFinite(anomaly.ts) ? anomaly.ts : this._clock();
    this._places.distrust(anomaly.device, ts);
    this._habits.distrust(anomaly.device);
  }

  /**
   * How often each detector was right, least trusted first.
   * @returns {any[]}
   */
  scores() {
    return this._trust.scores().map((row) => ({ ...row, askFirst: this._isWrong(row) }));
  }

  /**
   * Detectors that were wrong too often to block with no person.
   * @returns {string[]}
   */
  askFirst() {
    return this.scores()
      .filter((row) => row.askFirst)
      .map((row) => row.detector);
  }

  /**
   * Detectors that were wrong too often for one device. The others keep their
   * protection. Empty unless `onAskFirstFor` is given.
   * @returns {{ detector: string, device: string }[]}
   */
  askFirstFor() {
    if (!this._onAskFirstFor) return [];
    return this._trust
      .pairs()
      .filter((row) => this._isTooWrong(row))
      .map(({ detector, device }) => ({ detector, device }));
  }

  /**
   * The different small signs of one device in the last 24 hours. One is normal.
   * From 3 on it is worth a look.
   * @param {string} device
   * @returns {{ device: string, signs: string[], several: boolean }}
   */
  clues(device) {
    const kinds = this._clues.of(device, this._clock());
    return { device, signs: clueTexts(kinds), several: kinds.length >= MIN_KINDS };
  }

  /**
   * The places a device normally reaches. A suggestion only: a person passes it
   * to `fence.allowOnly`.
   * @param {string} device
   * @returns {any}
   */
  places(device) {
    return this._places.suggest(device, this._clock());
  }

  /** Devices with at least one remembered event. @returns {string[]} */
  devices() {
    return [...this._places.devices.keys()];
  }

  /**
   * @returns {any}
   */
  checkpoint() {
    return {
      v: 1,
      blocks: [...this._trust.blocks].map(([id, row]) => [
        id,
        row.device,
        row.reasons,
        row.ts,
        row.practice,
        row.answer,
      ]),
      votes: [...this._trust.votes],
      counts: [...this._trust.counts].map(([id, row]) => [id, row.right, row.wrong, row.blocks]),
      devices: [...this._places.devices].map(([id, row]) => [
        id,
        row.since,
        row.distrustUntil,
        row.overflow,
        [...row.places].map(([place, seen]) => [place, seen.days, seen.day, seen.first]),
      ]),
      habits: [...this._habits.devices].map(([id, row]) => [
        id,
        [...row.days],
        row.total,
        row.day,
        row.bytes,
        [...row.hours],
      ]),
      practice: [
        this._practice.since,
        this._practice.day,
        this._practice.days,
        this._practice.slowed,
      ],
    };
  }

  /**
   * Load a checkpoint. One bad row rejects the whole document.
   * @param {any} data
   * @returns {void}
   */
  restore(data) {
    const need = (/** @type {unknown} */ ok) => {
      if (!ok) throw new LearnError('CHECKPOINT_IS_INVALID', 'the learner checkpoint is invalid');
    };
    const list = (
      /** @type {any} */ rows,
      /** @type {number} */ width,
      /** @type {number} */ max,
    ) => {
      need(Array.isArray(rows) && rows.length <= max);
      for (const row of rows) need(Array.isArray(row) && row.length === width && isName(row[0]));
      need(new Set(rows.map((/** @type {any} */ row) => row[0])).size === rows.length);
      return rows;
    };
    const whole = (/** @type {any[]} */ ...values) => {
      for (const value of values) need(Number.isSafeInteger(value) && value >= 0);
    };
    need(data && data.v === 1);
    const trust = new Trust();
    const places = new Places(this._limits);
    for (const [id, device, reasons, ts, practice, answer] of list(data.blocks, 6, 1000)) {
      need(isName(device) && Array.isArray(reasons) && reasons.length > 0 && reasons.length <= 32);
      need(reasons.every(isName) && Number.isFinite(ts));
      need(typeof practice === 'boolean' && [null, true, false].includes(answer));
      trust.blocks.set(id, { device, reasons: [...reasons], ts, practice, answer });
    }
    for (const [key, right] of list(data.votes, 2, 4096)) {
      need(typeof right === 'boolean');
      trust.votes.set(key, right);
    }
    for (const [id, right, wrong, blocks] of list(data.counts, 4, 256)) {
      whole(right, wrong, blocks);
      trust.counts.set(id, { right, wrong, blocks });
    }
    for (const row of list(data.devices, 5, this._limits.maxDevices)) {
      const [id, since, distrustUntil, overflow, seen] = row;
      need(Number.isFinite(since) && Number.isFinite(distrustUntil));
      need(typeof overflow === 'boolean');
      const map = new Map();
      for (const [place, days, day, first] of list(seen, 4, this._limits.maxPlaces)) {
        whole(days, day);
        need(Number.isFinite(first));
        map.set(place, { days, day, first });
      }
      places.devices.set(id, { since, distrustUntil, overflow, places: map, names: new Map() });
    }
    const habits = new Habits({ ...this._limits, hourOf: this._hourOf });
    for (const [id, days, total, day, bytes, hours] of list(
      data.habits,
      6,
      this._limits.maxDevices,
    )) {
      need(Array.isArray(days) && days.length <= KEEP_DAYS && total >= days.length);
      need(Array.isArray(hours) && hours.length === 24);
      whole(...hours, ...days, total, day, bytes);
      habits.devices.set(id, {
        days: [...days],
        total,
        day,
        bytes,
        hours: [...hours],
        hourKey: '',
        told: [-1, -1, -1],
      });
    }
    const practice = new Practice();
    need(Array.isArray(data.practice) && data.practice.length === 4);
    const [since, day, days, slowed] = data.practice;
    need(since === null || Number.isFinite(since));
    need(Number.isSafeInteger(day) && day >= -1);
    whole(days, slowed);
    Object.assign(practice, { since, day, days, slowed });
    this._trust = trust;
    this._places = places;
    this._habits = habits;
    this._practice = practice;
    this._asked.clear();
    this._askedFor.clear();
    this._clues = new Clues(this._limits.maxDevices);
    this._tell();
  }

  /**
   * Tell the owner about something odd. It never blocks and never slows down.
   * @param {string} device
   * @param {'amount' | 'hour' | 'growth' | 'twin' | 'several'} reason
   * @param {(name: string) => string} text
   * @returns {void}
   */
  _unusual(device, reason, text) {
    let name = device;
    try {
      name = String(this._nameOf(device) || device).slice(0, 256);
    } catch {
      // A broken name lookup must not hide the message.
    }
    const message = text(name);
    try {
      const row = { ts: this._clock(), kind: 'unusual', urgent: false, device, reason, message };
      this._onUnusual(row);
    } catch {
      // A broken listener must not stop learning.
    }
    if (reason !== 'several') this._addClue(device, reason, this._clock());
  }

  /**
   * One small sign means little. Several different ones on one day are reported.
   * @param {string} device
   * @param {unknown} id
   * @param {unknown} at
   * @returns {void}
   */
  _addClue(device, id, at) {
    const ts = typeof at === 'number' && Number.isFinite(at) ? at : this._clock();
    // Everything about a new device is new.
    const known = this._places.devices.get(device);
    if (!known || ts - known.since < this._limits.learnDays * DAY) return;
    const kinds = this._clues.add(device, id, ts);
    if (!kinds) return;
    this._unusual(
      device,
      'several',
      (name) =>
        `${name} shows ${kinds.length} different small signs on one day: ` +
        `${clueTexts(kinds).join('; ')}. Each one can be harmless. Together they are worth a look.`,
    );
  }

  /**
   * @param {string} device
   * @param {string[]} reasons
   * @param {number} ts
   * @param {boolean} right
   */
  _vote(device, reasons, ts, right) {
    this._trust.vote(device, reasons, ts, right);
    this._tell();
  }

  /**
   * Report each detector once when it starts to be wrong too often.
   * @returns {void}
   */
  _tell() {
    const now = new Set(this.askFirst());
    for (const id of [...this._asked]) if (!now.has(id)) this._asked.delete(id);
    for (const id of now) {
      if (this._asked.has(id)) continue;
      this._asked.add(id);
      this._onAskFirst(id);
    }
    const rows = this.askFirstFor();
    const keys = new Set(rows.map((row) => `${row.detector}|${row.device}`));
    for (const key of [...this._askedFor]) if (!keys.has(key)) this._askedFor.delete(key);
    for (const { detector, device } of rows) {
      const key = `${detector}|${device}`;
      if (this._askedFor.has(key)) continue;
      this._askedFor.add(key);
      this._onAskFirstFor(detector, device);
    }
  }

  /**
   * When the host can ask first for one device, the mistakes of a single device do
   * not take a detector away from all the others.
   * @param {{ detector: string, right: number, wrong: number }} row
   * @returns {boolean}
   */
  _isWrong(row) {
    if (!this._isTooWrong(row)) return false;
    return !this._onAskFirstFor || this._trust.wrongDevices(row.detector) > 1;
  }

  /**
   * @param {{ right: number, wrong: number }} row
   * @returns {boolean}
   */
  _isTooWrong(row) {
    const { minWrong, maxWrongShare } = this._limits;
    return row.wrong >= minWrong && row.wrong / (row.right + row.wrong) >= maxWrongShare;
  }
}

/**
 * @param {unknown} value
 * @returns {value is string}
 */
function isName(value) {
  return typeof value === 'string' && value !== '' && value.length <= 512 && !FORBIDDEN.has(value);
}

/**
 * @param {any} opts
 */
function person(opts) {
  const by = opts && opts.by;
  if (typeof by !== 'string' || by.trim() === '' || by.length > 64) {
    throw new LearnError('BY_IS_REQUIRED', 'by must name a person, 1 to 64 characters');
  }
}

/**
 * @param {string} message
 * @returns {never}
 */
function bad(message) {
  throw new LearnError('OPTIONS_ARE_INVALID', message);
}

/**
 * @param {any} [opts]
 * @returns {Learner}
 */
function createLearner(opts) {
  return new Learner(opts);
}

module.exports = { createLearner, LearnError };

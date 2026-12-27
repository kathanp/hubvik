'use strict';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const MAX_DEVICES = 512;
const MAX_ROWS = 200;
const MAX_DAYS = 35;
const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);

/** What each audit event means. An event that is not here is not shown. */
const WORDS = Object.freeze({
  applied: 'Blocked',
  watched: 'Kept slow for a while after its block',
  undone: 'The block was undone',
  rejected: 'A block was refused',
  'block-expired': 'The block ended',
  'apply-failed': 'The firewall command failed',
  skipped: 'Not blocked',
  'repair-opened': 'Repair mode was opened',
  'repair-closed': 'Repair mode was closed',
  fenced: 'Limited to its allowed places',
  unfenced: 'The limit was removed',
  outside: 'Tried a place that is not on its list',
  'new-device': 'Joined the network for the first time',
  welcomed: 'Accepted as your device',
  refused: 'Refused as not your device',
  disguise: 'Looks like a blocked device with a new address',
  'group-call': 'Tried to reach a device that its group may not reach',
});

/** The counts in the weekly summary. */
const COUNTS = Object.freeze({
  undone: 'undone',
  'new-device': 'newDevices',
  disguise: 'disguises',
  repaired: 'repaired',
  'group-call': 'groupCalls',
});

/** Remembers what happened to each device, and counts each day. */
class History {
  constructor() {
    /** @type {Map<string, any[]>} */
    this.devices = new Map();
    /** @type {Map<number, Record<string, number>>} */
    this.days = new Map();
  }

  /**
   * Read one audit entry from the enforcer, the fence, or the groups.
   * @param {any} entry
   * @returns {void}
   */
  add(entry) {
    if (!entry || typeof entry.event !== 'string' || !Number.isFinite(entry.ts)) return;
    this._count(entry);
    const { device, event } = entry;
    if (typeof device !== 'string' || !device || FORBIDDEN.has(device)) return;
    if (!Object.hasOwn(WORDS, event)) return;
    const rows = this.devices.get(device) || [];
    const last = rows.at(-1);
    const address = typeof entry.address === 'string' ? entry.address : null;
    const detector = typeof entry.detector === 'string' ? entry.detector : null;
    // An attack can repeat one event thousands of times.
    if (
      last &&
      last.event === event &&
      last.detector === detector &&
      (last.address === address || event === 'outside') &&
      entry.ts - last.ts < HOUR
    ) {
      last.count += 1;
      last.ts = entry.ts;
      last.address = address;
      return;
    }
    rows.push({
      ts: entry.ts,
      event,
      slow: entry.action === 'slow-device',
      detector,
      address,
      by: typeof entry.by === 'string' ? entry.by : null,
      packets: Number.isSafeInteger(entry.packets) ? entry.packets : null,
      practice: entry.dryRun === true,
      count: 1,
    });
    if (rows.length > MAX_ROWS) rows.shift();
    this.devices.delete(device);
    this.devices.set(device, rows);
    if (this.devices.size > MAX_DEVICES) {
      this.devices.delete(/** @type {string} */ (this.devices.keys().next().value));
    }
  }

  /**
   * Newest first.
   * @param {string} device
   * @returns {any[]}
   */
  of(device) {
    return (this.devices.get(device) || []).map((row) => ({ ...row, text: textOf(row) })).reverse();
  }

  /**
   * Add up the last 7 days, today included.
   * @param {number} now
   * @returns {Record<string, number>}
   */
  week(now) {
    const today = Math.floor(now / DAY);
    /** @type {Record<string, number>} */
    const sum = { blocked: 0, practice: 0, practiceSlowed: 0, slowed: 0, packets: 0 };
    for (const name of Object.values(COUNTS)) sum[name] = 0;
    for (const [day, row] of this.days) {
      if (day <= today - 7 || day > today) continue;
      for (const [name, value] of Object.entries(row)) sum[name] += value;
    }
    return sum;
  }

  /** @returns {any} */
  save() {
    return {
      devices: [...this.devices].map(([id, rows]) => [id, rows.map((row) => ({ ...row }))]),
      days: [...this.days].map(([day, row]) => [day, { ...row }]),
    };
  }

  /**
   * @param {any} data
   * @returns {History}
   */
  static load(data) {
    const need = (/** @type {unknown} */ ok) => {
      if (!ok) throw new TypeError('the owner checkpoint is invalid');
    };
    const text = (/** @type {any} */ value) =>
      value === null || (typeof value === 'string' && value.length <= 256);
    const history = new History();
    need(data && Array.isArray(data.devices) && data.devices.length <= MAX_DEVICES);
    need(Array.isArray(data.days) && data.days.length <= MAX_DAYS);
    for (const pair of data.devices) {
      need(Array.isArray(pair) && typeof pair[0] === 'string' && !FORBIDDEN.has(pair[0]));
      need(Array.isArray(pair[1]) && pair[1].length <= MAX_ROWS);
      const rows = pair[1].map((/** @type {any} */ row) => {
        need(row && Object.hasOwn(WORDS, row.event) && Number.isFinite(row.ts));
        need(text(row.detector) && text(row.address) && text(row.by));
        need(row.packets === null || Number.isSafeInteger(row.packets));
        need(Number.isSafeInteger(row.count) && row.count > 0);
        const { ts, event, detector, address, by, packets, count } = row;
        const [slow, practice] = [row.slow === true, row.practice === true];
        return { ts, event, slow, detector, address, by, packets, practice, count };
      });
      history.devices.set(pair[0], rows);
    }
    const names = Object.keys(history.week(0));
    for (const pair of data.days) {
      need(Array.isArray(pair) && Number.isSafeInteger(pair[0]) && pair[1]);
      /** @type {Record<string, number>} */
      const row = {};
      for (const name of Object.keys(pair[1])) {
        need(names.includes(name) && Number.isSafeInteger(pair[1][name]) && pair[1][name] >= 0);
        row[name] = pair[1][name];
      }
      history.days.set(pair[0], row);
    }
    return history;
  }

  /**
   * @param {any} entry
   */
  _count(entry) {
    /** @type {[string, number][]} */
    const add = [];
    if (entry.event === 'applied') {
      const slow = entry.action === 'slow-device';
      if (entry.dryRun === true) add.push([slow ? 'practiceSlowed' : 'practice', 1]);
      else add.push([slow ? 'slowed' : 'blocked', 1]);
    }
    if (Object.hasOwn(COUNTS, entry.event)) {
      add.push([/** @type {any} */ (COUNTS)[entry.event], 1]);
    }
    const over = entry.event === 'block-expired' || entry.event === 'undone';
    if (over && Number.isSafeInteger(entry.packets)) add.push(['packets', entry.packets]);
    if (add.length === 0) return;
    const day = Math.floor(entry.ts / DAY);
    const row = this.days.get(day) || {};
    for (const [name, value] of add) row[name] = (row[name] || 0) + value;
    this.days.set(day, row);
    if (this.days.size > MAX_DAYS) this.days.delete(Math.min(...this.days.keys()));
  }
}

/**
 * @param {any} row
 * @returns {string}
 */
function textOf(row) {
  let text = /** @type {Record<string, string>} */ (WORDS)[row.event];
  if (row.slow && row.event === 'applied') text = 'Slowed down';
  if (row.slow && row.event === 'block-expired') text = 'Full speed again';
  if (row.detector) text += `, reason: ${row.detector}`;
  if (row.address) text += `, address: ${row.address}`;
  if (row.packets > 0) text += `, stopped at least ${row.packets.toLocaleString('en-US')} packets`;
  if (row.by) text += `, by ${row.by}`;
  if (row.count > 1) text += ` (${row.count} times)`;
  return row.practice ? `Practice: ${text}` : text;
}

/**
 * The weekly summary in plain words.
 * @param {Record<string, number>} week
 * @param {number} waiting questions without an answer
 * @returns {string}
 */
function weekText(week, waiting) {
  /** @type {string[]} */
  const parts = [];
  const add = (
    /** @type {number} */ count,
    /** @type {string} */ one,
    /** @type {string} */ many,
  ) => {
    if (count > 0) parts.push(count === 1 ? one : `${count.toLocaleString('en-US')} ${many}`);
  };
  add(week.blocked, '1 attack was blocked', 'attacks were blocked');
  add(
    week.practice,
    '1 block would have happened in practice',
    'blocks would have happened in practice',
  );
  add(
    week.practiceSlowed,
    '1 device would have been slowed down in practice',
    'times a device would have been slowed down in practice',
  );
  add(week.slowed, '1 device was slowed down', 'times a device was slowed down');
  add(week.packets, 'at least 1 packet was stopped', 'packets or more were stopped');
  add(week.undone, '1 block was undone', 'blocks were undone');
  add(week.newDevices, '1 new device joined', 'new devices joined');
  add(
    week.disguises,
    '1 blocked device seemed to come back',
    'blocked devices seemed to come back',
  );
  add(week.groupCalls, '1 device tried to reach another group', 'tries to reach another group');
  add(week.repaired, 'the firewall was repaired once', 'firewall repairs were needed');
  const story = parts.length > 0 ? `${parts.join('. ')}.` : 'Nothing happened.';
  const tail =
    waiting === 0
      ? ''
      : ` ${waiting === 1 ? '1 question waits' : `${waiting} questions wait`} for you.`;
  return `Your last 7 days. ${story.replace(/(^|\. )([a-z])/g, (_, gap, letter) => gap + letter.toUpperCase())}${tail}`;
}

module.exports = { History, weekText };

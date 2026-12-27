'use strict';

const { put } = require('./trust');

const DAY = 86_400_000;
const KEEP_DAYS = 14;
const WEEK_DAYS = 7;

/**
 * Remembers how much each device sends in a day, and at which hours it is active.
 *
 * It compares today with the highest of the last 14 days, so one busy day of the
 * week does not look strange. A day far above the rest is stored as twice the old
 * highest, so one attack cannot raise the normal level at once.
 */
class Habits {
  /**
   * @param {{ learnDays: number, amountFactor: number, growthFactor: number, minBytes: number, maxDevices: number, hourOf: (ts: number) => number }} limits
   */
  constructor(limits) {
    this.limits = limits;
    /** @type {Map<string, { days: number[], total: number, day: number, bytes: number, hours: number[], hourKey: string, told: number[] }>} */
    this.devices = new Map();
  }

  /**
   * Read one flow. Returns what is unusual about it, at most once a day for each.
   * @param {any} event
   * @param {number} ts
   * @returns {('amount' | 'hour' | 'growth')[]}
   */
  observe(event, ts) {
    if (event.type !== 'flow') return [];
    const day = Math.floor(ts / DAY);
    let row = this.devices.get(event.device);
    if (!row) {
      row = {
        days: [],
        total: 0,
        day,
        bytes: 0,
        hours: new Array(24).fill(0),
        hourKey: '',
        told: [-1, -1, -1],
      };
      put(this.devices, event.device, row, this.limits.maxDevices);
    }
    // A late event must not reopen a day that is over.
    if (day < row.day) return [];
    /** @type {('amount' | 'hour' | 'growth')[]} */
    const odd = [];
    if (day > row.day) {
      this._close(row, day);
      if (this._isGrowing(row) && (row.told[2] < 0 || day - row.told[2] >= WEEK_DAYS)) {
        row.told[2] = day;
        odd.push('growth');
      }
    }
    if (Number.isFinite(event.bytesOut) && event.bytesOut > 0) {
      row.bytes = Math.min(Number.MAX_SAFE_INTEGER, row.bytes + Math.ceil(event.bytesOut));
    }

    const hour = this.limits.hourOf(ts);
    if (Number.isInteger(hour) && hour >= 0 && hour < 24) {
      const key = `${day}|${hour}`;
      if (key !== row.hourKey) {
        row.hourKey = key;
        if (this._isNewHour(row, hour) && row.told[1] !== day) {
          row.told[1] = day;
          odd.push('hour');
        }
        row.hours[hour] += 1;
      }
    }
    if (row.told[0] !== day && this._isTooMuch(row)) {
      row.told[0] = day;
      odd.push('amount');
    }
    return odd;
  }

  /**
   * Forget today after a clear attack, so it does not become normal.
   * @param {string} device
   * @returns {void}
   */
  distrust(device) {
    const row = this.devices.get(device);
    if (row) row.bytes = 0;
  }

  /**
   * @param {string} device
   * @returns {{ device: string, ready: boolean, days: number, usualBytes: number, mostBytes: number, todayBytes: number, hours: number[] } | null}
   */
  describe(device) {
    const row = this.devices.get(device);
    if (!row) return null;
    const hours = row.hours.flatMap((count, hour) => (count > 0 ? [hour] : []));
    return {
      device,
      ready: row.days.length >= this.limits.learnDays,
      days: row.total,
      usualBytes: median(row.days),
      mostBytes: Math.max(0, ...row.days),
      todayBytes: row.bytes,
      hours,
    };
  }

  /**
   * @param {any} row
   * @param {number} day
   */
  _close(row, day) {
    // A day with no traffic says that the device was off, not that it is quiet.
    if (row.bytes > 0) {
      const most = Math.max(0, ...row.days);
      row.days.push(most > 0 ? Math.min(row.bytes, most * 2) : row.bytes);
      if (row.days.length > KEEP_DAYS) row.days.shift();
      row.total += 1;
    }
    row.day = day;
    row.bytes = 0;
  }

  /**
   * @param {any} row
   * @returns {boolean}
   */
  _isTooMuch(row) {
    const { learnDays, amountFactor, minBytes } = this.limits;
    if (row.days.length < learnDays || row.bytes < minBytes) return false;
    return row.bytes > amountFactor * Math.max(...row.days);
  }

  /**
   * Compare the last 7 days with the 7 before. Slow growth never looks unusual from
   * one day to the next, so this looks at it from further away.
   * @param {any} row
   * @returns {boolean}
   */
  _isGrowing(row) {
    if (row.days.length < KEEP_DAYS) return false;
    const before = median(row.days.slice(0, WEEK_DAYS));
    const after = median(row.days.slice(-WEEK_DAYS));
    return after >= this.limits.minBytes && after >= this.limits.growthFactor * before;
  }

  /**
   * A device that is active at most hours has no quiet time to compare with.
   * @param {any} row
   * @param {number} hour
   * @returns {boolean}
   */
  _isNewHour(row, hour) {
    if (row.total < KEEP_DAYS || row.hours[hour] > 0) return false;
    return row.hours.filter((/** @type {number} */ count) => count > 0).length <= 12;
  }
}

/**
 * @param {number[]} list
 * @returns {number}
 */
function median(list) {
  if (list.length === 0) return 0;
  const sorted = [...list].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
}

module.exports = { Habits, median, KEEP_DAYS };

'use strict';

const DAY = 86_400_000;
const MAX_BLOCKS = 1000;
const MAX_VOTES = 4096;

/**
 * Counts right and wrong blocks for each detector.
 *
 * The score is a Beta estimate that starts at one right and one wrong, so a
 * detector with few answers stays near one half. One device gives one vote per
 * detector per day, and the last answer counts, so one noisy device cannot
 * decide alone in a day.
 */
class Trust {
  constructor() {
    /** @type {Map<string, { device: string, reasons: string[], ts: number, practice: boolean, answer: boolean | null }>} */
    this.blocks = new Map();
    /** @type {Map<string, boolean>} */
    this.votes = new Map();
    /** @type {Map<string, { right: number, wrong: number, blocks: number }>} */
    this.counts = new Map();
  }

  /**
   * @param {string} id
   * @param {string} device
   * @param {string[]} reasons
   * @param {number} ts
   * @param {boolean} practice
   * @returns {void}
   */
  block(id, device, reasons, ts, practice) {
    if (!this.blocks.has(id)) for (const reason of reasons) this._count(reason).blocks += 1;
    put(this.blocks, id, { device, reasons, ts, practice, answer: null }, MAX_BLOCKS);
  }

  /**
   * Remember what the owner said about one block. The last answer counts.
   * @param {string} id
   * @param {boolean} right
   * @returns {void}
   */
  answer(id, right) {
    const row = this.blocks.get(id);
    if (row) row.answer = right;
  }

  /**
   * @param {string} device
   * @param {string[]} reasons
   * @param {number} ts
   * @param {boolean} right
   * @returns {void}
   */
  vote(device, reasons, ts, right) {
    for (const reason of reasons) {
      const key = `${Math.floor(ts / DAY)}|${reason}|${device}`;
      const before = this.votes.get(key);
      if (before === right) continue;
      const count = this._count(reason);
      if (before !== undefined) count[before ? 'right' : 'wrong'] -= 1;
      count[right ? 'right' : 'wrong'] += 1;
      put(this.votes, key, right, MAX_VOTES);
    }
  }

  /**
   * How many different devices were blocked by mistake for this reason.
   * @param {string} detector
   * @returns {number}
   */
  wrongDevices(detector) {
    const devices = new Set();
    for (const [key, right] of this.votes) {
      const [, reason, ...device] = key.split('|');
      if (!right && reason === detector) devices.add(device.join('|'));
    }
    return devices.size;
  }

  /**
   * Answers for each pair of detector and device.
   * @returns {{ detector: string, device: string, right: number, wrong: number }[]}
   */
  pairs() {
    /** @type {Map<string, { detector: string, device: string, right: number, wrong: number }>} */
    const out = new Map();
    for (const { device, reasons, answer } of this.blocks.values()) {
      if (answer === null) continue;
      for (const detector of reasons) {
        const key = `${detector}|${device}`;
        const row = out.get(key) || { detector, device, right: 0, wrong: 0 };
        row[answer ? 'right' : 'wrong'] += 1;
        out.set(key, row);
      }
    }
    return [...out.values()];
  }

  /** @returns {{ detector: string, right: number, wrong: number, unanswered: number, trust: number }[]} */
  scores() {
    return [...this.counts]
      .map(([detector, row]) => ({
        detector,
        right: row.right,
        wrong: row.wrong,
        blocks: row.blocks,
        trust: (row.right + 1) / (row.right + row.wrong + 2),
      }))
      .sort((a, b) => a.trust - b.trust || (a.detector < b.detector ? -1 : 1))
      .map(({ blocks, ...row }) => ({
        ...row,
        unanswered: Math.max(0, blocks - row.right - row.wrong),
      }));
  }

  /**
   * @param {string} detector
   */
  _count(detector) {
    let row = this.counts.get(detector);
    if (!row) {
      row = { right: 0, wrong: 0, blocks: 0 };
      put(this.counts, detector, row, 256);
    }
    return row;
  }
}

/**
 * Set one key and drop the oldest when the map is full.
 * @template V
 * @param {Map<string, V>} map
 * @param {string} key
 * @param {V} value
 * @param {number} max
 * @returns {void}
 */
function put(map, key, value, max) {
  map.delete(key);
  if (map.size >= max) map.delete(/** @type {string} */ (map.keys().next().value));
  map.set(key, value);
}

module.exports = { Trust, put };

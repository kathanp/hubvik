'use strict';

const DAY = 86_400_000;

/**
 * Remembers how practice mode went. Only days on which traffic was really seen
 * count, so a computer that was off does not look like a quiet week.
 */
class Practice {
  constructor() {
    /** Null until practice mode was seen. @type {number | null} */
    this.since = null;
    this.day = -1;
    this.days = 0;
    this.slowed = 0;
    this.active = false;
  }

  /**
   * @param {number} ts
   * @returns {void}
   */
  start(ts) {
    if (this.since === null) this.since = ts;
    this.active = true;
  }

  /**
   * @param {number} ts
   * @returns {void}
   */
  seen(ts) {
    // Old recordings may teach habits, but they are not practice.
    if (!this.active || this.since === null || ts < this.since) return;
    const day = Math.floor(ts / DAY);
    if (day <= this.day) return;
    this.day = day;
    this.days += 1;
  }

  /**
   * @param {Iterable<{ practice: boolean, device: string, answer: boolean | null, reasons: string[] }>} blocks
   * @param {(detector: string, device: string) => boolean} asksFirst
   * @param {number} readyDays
   */
  report(blocks, asksFirst, readyDays) {
    const rows = [...blocks].filter((row) => row.practice);
    const right = rows.filter((row) => row.answer === true).length;
    const wrong = rows.filter((row) => row.answer === false);
    const unanswered = rows.length - right - wrong.length;
    // A detector that asks first can no longer make that mistake by itself.
    const open = wrong.filter(
      (row) => !row.reasons.every((id) => asksFirst(id, row.device)),
    ).length;
    /** @type {'not-started' | 'too-early' | 'answer-first' | 'mistakes' | 'ready'} */
    let verdict = 'ready';
    if (this.since === null) verdict = 'not-started';
    else if (this.days < readyDays) verdict = 'too-early';
    else if (unanswered > 0) verdict = 'answer-first';
    else if (open > 0) verdict = 'mistakes';
    const counts = {
      days: this.days,
      needDays: readyDays,
      blocks: rows.length,
      right,
      wrong: wrong.length,
      unanswered,
      slowed: this.slowed,
    };
    return { ready: verdict === 'ready', verdict, ...counts, message: say(verdict, counts, open) };
  }
}

/**
 * @param {string} verdict
 * @param {{ days: number, needDays: number, blocks: number, right: number, wrong: number, unanswered: number }} row
 * @param {number} open
 * @returns {string}
 */
function say(verdict, row, open) {
  if (verdict === 'not-started') return 'Practice mode has not run yet. Start it first.';
  const days = many(row.days, 'day');
  const story =
    row.blocks === 0
      ? `In ${days} of practice, nothing would have been blocked.`
      : `In ${days} of practice, ${many(row.blocks, 'block')} would have happened. ` +
        `You marked ${row.right} as right and ${row.wrong} as ${row.wrong === 1 ? 'a mistake' : 'mistakes'}.`;
  if (verdict === 'too-early') {
    return `${story} Keep practicing until there are ${many(row.needDays, 'day')}.`;
  }
  if (verdict === 'answer-first') {
    return `${story} ${row.unanswered} ${row.unanswered === 1 ? 'has' : 'have'} no answer yet. Answer first, then look here again.`;
  }
  if (verdict === 'mistakes') {
    return (
      `${story} ${open === 1 ? '1 mistake' : `${open} mistakes`} could happen again. Put those ` +
      'devices on the protected list, or make that detector ask first.'
    );
  }
  if (row.blocks === 0) {
    return `${story} That says your devices would not be blocked by mistake. It does not show that a real attack would be caught.`;
  }
  return `${story} No open mistake is left, so real blocking looks safe to try.`;
}

/**
 * @param {number} count
 * @param {string} word
 */
function many(count, word) {
  return `${count} ${word}${count === 1 ? '' : 's'}`;
}

module.exports = { Practice };

'use strict';

const HOUR = 3_600_000;
const STORY_MS = 30 * 60_000;
const MAX_STEPS = 3;

/**
 * The few things to do now, most important first. It uses a fixed order: hubvik
 * itself must work, then real attacks, then questions, then small signs.
 * @param {{ status: any, active: any[], pending: any[], notices: any[], problems: any[], unanswered: any[], waiting: any[], clues: { device: string, signs: string[] }[], name: (id: string) => string, now: number }} view
 * @returns {{ text: string, device: string | null, kind: 'check' | 'look' | 'answer' }[]}
 */
function firstSteps(view) {
  const { status, name, now } = view;
  /** @type {{ text: string, device: string | null, kind: 'check' | 'look' | 'answer' }[]} */
  const out = [];
  const add = (
    /** @type {string} */ text,
    /** @type {string | null} */ device = null,
    /** @type {'check' | 'look' | 'answer'} */ kind = device === null ? 'check' : 'look',
  ) => {
    // One device needs one step, the most important one.
    if (device === null || !out.some((row) => row.device === device))
      out.push({ text, device, kind });
  };
  const check = view.notices.find((row) => ['check-failed', 'repaired'].includes(row.kind));
  if (check && check.kind === 'check-failed' && now - check.ts < HOUR) {
    add('Check the gateway. hubvik could not confirm that its blocks are in place.');
  }
  if (status.paused) {
    add(
      'Look at your network. Many devices looked like attackers, so automatic blocking is paused.',
    );
  }
  for (const row of view.problems) {
    if (now - row.ts < 24 * HOUR) add(`Repair your alerts. The last one by ${row.name} failed.`);
  }
  const blocks = view.active.filter((row) => row.action !== 'slow-device');
  blocks.sort((a, b) => rank(a) - rank(b) || b.approvedTs - a.approvedTs);
  for (const row of blocks) {
    const [first, ...more] = (row.touched || []).map(name);
    const also = first
      ? ` Then check ${first}${more.length > 0 ? ` and ${more.length} more` : ''}, which it contacted.`
      : '';
    const what = status.dryRun ? 'hubvik would have blocked it' : 'hubvik blocked it';
    add(`Look at ${name(row.device)}. ${what}.${also}`, row.device);
  }
  for (const row of view.waiting.filter((item) => item.like && !item.refused)) {
    add(
      `Decide about ${name(row.device)}. It looks like a blocked device in disguise.`,
      row.device,
      'answer',
    );
  }
  for (const row of view.pending)
    add(`Decide if ${name(row.device)} must be blocked.`, row.device, 'answer');
  for (const row of view.waiting.filter((item) => !item.like && !item.refused)) {
    add(`Say if the new device ${name(row.device)} is yours.`, row.device, 'answer');
  }
  for (const row of view.clues) {
    add(
      `Look at ${name(row.device)}. It shows ${row.signs.length} small signs on one day.`,
      row.device,
    );
  }
  for (const row of view.unanswered) {
    add(`Say if the last block of ${name(row.device)} was right.`, row.device, 'answer');
  }
  return out.slice(0, MAX_STEPS);
}

/**
 * A device that is cut off comes before one that lost a single address.
 * @param {any} row
 */
function rank(row) {
  return row.action === 'isolate-device' ? 0 : 1;
}

/**
 * Join messages about one device that came close together, so ten messages about one
 * attack read as one story. An urgent message leads its story.
 * @param {any[]} notices newest first
 * @returns {{ head: any, rest: any[] }[]}
 */
function stories(notices) {
  /** @type {{ rows: any[], last: number }[]} */
  const out = [];
  /** @type {Map<string, { rows: any[], last: number }>} */
  const open = new Map();
  for (const row of notices) {
    const device = typeof row.device === 'string' ? row.device : null;
    const story = device === null ? undefined : open.get(device);
    if (story && story.last - row.ts <= STORY_MS) {
      story.rows.push(row);
      story.last = row.ts;
      continue;
    }
    const next = { rows: [row], last: row.ts };
    out.push(next);
    if (device !== null) open.set(device, next);
  }
  return out.map(({ rows }) => {
    const head = rows.find((row) => row.urgent) || rows[0];
    return { head, rest: rows.filter((row) => row !== head) };
  });
}

module.exports = { firstSteps, stories };

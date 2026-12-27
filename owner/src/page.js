'use strict';

const { createHash } = require('node:crypto');

const STYLE = `
:root{font:17px/1.5 system-ui,sans-serif;background:#fff;color:#1a1a1a}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;background:#17181a;color:#eee}}
body{max-width:44rem;margin:0 auto;padding:1rem}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}
article{border:1px solid #8886;border-radius:.6rem;padding:.8rem 1rem;margin:.7rem 0;overflow-wrap:anywhere}
article p{margin:.2rem 0}
form{display:inline}
button{font:inherit;padding:.5rem 1rem;margin:.5rem .5rem 0 0;border-radius:.5rem;border:1px solid #888;cursor:pointer}
input{font:inherit;padding:.5rem;width:100%;box-sizing:border-box;margin:.4rem 0}
.urgent{border-left:.4rem solid #c62828}
.banner{padding:.7rem 1rem;border-radius:.6rem;background:#8882}
.small{opacity:.75;font-size:.9rem}
li{margin:.4rem 0;overflow-wrap:anywhere}
`;

const STYLE_HASH = createHash('sha256').update(STYLE).digest('base64');

/** No script runs on this page, and it loads nothing from anywhere. */
const POLICY = [
  "default-src 'none'",
  `style-src 'sha256-${STYLE_HASH}'`,
  "form-action 'self'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join('; ');

/**
 * @param {unknown} value
 * @returns {string}
 */
function escape(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/**
 * @param {string} body
 * @param {boolean} refresh
 * @returns {string}
 */
function layout(body, refresh) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
${refresh ? '<meta http-equiv="refresh" content="20">' : ''}
<title>hubvik</title><style>${STYLE}</style></head><body><h1>hubvik</h1>${body}</body></html>`;
}

/**
 * @param {string} message
 * @returns {string}
 */
function loginPage(message) {
  return layout(
    `${message ? `<p class="banner" role="alert">${escape(message)}</p>` : ''}
<form method="post" action="/login"><label>Password
<input type="password" name="password" autocomplete="current-password" required autofocus></label>
<button>Sign in</button></form>`,
    false,
  );
}

/**
 * @param {string} csrf
 * @param {(action: string) => boolean} may
 * @returns {(action: string, label: string, id?: string, field?: string) => string}
 */
function buttons(csrf, may) {
  return (action, label, id = '', field = '') =>
    action === 'logout' || may(action)
      ? `<form method="post" action="/${action}"><input type="hidden" name="csrf" value="${csrf}">` +
        `<input type="hidden" name="id" value="${escape(id)}">${field}<button>${label}</button></form>`
      : '';
}

/**
 * @param {string} device
 * @returns {string}
 */
function link(device) {
  return `/device?id=${encodeURIComponent(device)}`;
}

/**
 * @param {{ status: any, active: any[], pending: any[], first: { text: string, device: string | null, kind: string }[], stories: { head: any, rest: any[] }[], problems: any[], flash: string, csrf: string, now: number, canConfirm: boolean, summary: string, readiness: any, unanswered: any[], devices: string[], person: { name: string, role: string }, may: (action: string) => boolean, name: (id: string) => string, waiting: any[], fenced: any[], ideas: any[] }} view
 * @returns {string}
 */
function mainPage(view) {
  const { status, csrf, now } = view;
  const button = buttons(csrf, view.may);
  const repair = (/** @type {any} */ row) =>
    row.action === 'isolate-device' && view.may('repair')
      ? `<p><a href="${link(row.device)}">${row.repair ? 'Repair mode is open' : 'Repair this device'}</a></p>`
      : '';
  const active = view.active.map(
    (
      row,
    ) => `<article${row.action === 'slow-device' ? '' : ' class="urgent"'}><p><strong>${escape(row.summary)}</strong></p>
<p>${endsIn(row.expiresTs - now)}. ${row.automatic ? 'Done automatically' : `Approved by ${escape(row.approvedBy)}`}.</p>
${row.status === 'active' ? '' : '<p>The firewall has not confirmed this block yet.</p>'}
${proof(row)}${touched(row, view.name)}
<p><a href="${link(row.device)}">What to do</a></p>
${button('undo', 'Undo, this was a mistake', row.id)}${view.canConfirm && row.action !== 'slow-device' ? button('confirm', 'Yes, it was an attack', row.id) : ''}${repair(row)}</article>`,
  );
  const pending = view.pending.map(
    (row) => `<article><p><strong>${escape(row.summary)}?</strong></p>
<p>Reason: ${escape(row.detector)}</p>
${button('approve', 'Approve', row.id)}${button('reject', 'Reject', row.id)}</article>`,
  );
  const asksFor = (status.askFirstFor || []).map(
    (
      /** @type {{ detector: string, device: string }} */ row,
    ) => `<article><p>${escape(row.detector)} was wrong too often for ${escape(view.name(row.device))}, so it asks you first for that device only.</p>
${button('trust', 'Let it block automatically again', `${row.detector}|${row.device}`)}</article>`,
  );
  const unanswered = view.unanswered.map(
    (
      row,
    ) => `<article><p><strong>${escape(view.name(row.device))}</strong> ${row.practice ? 'would have been' : 'was'} blocked ${ago(now - row.ts)}. Was that right?</p>
<p>Reason: ${row.reasons.map(escape).join(', ')}</p>
${button('confirm', 'Yes, it was an attack', row.id)}${button('deny', 'No, a mistake', row.id)}</article>`,
  );
  const joined = (/** @type {any} */ row) =>
    `<article class="urgent"><p><strong>New device: ${escape(view.name(row.device))}</strong></p>
<p>${row.like ? `It looks like ${escape(view.name(row.like))}, which is blocked, with a new address. ` : ''}${row.refused ? 'You said it is not yours. ' : ''}${internet(row)}</p>
${button('welcome', 'It is mine', row.device)}${row.refused ? '' : button('refuse', 'Not mine, keep it off', row.device)}</article>`;
  const questions = [
    ...pending,
    ...view.waiting.filter((row) => !row.refused).map(joined),
    ...unanswered,
  ];
  const refused = view.waiting.filter((row) => row.refused).map(joined);
  const fenced = view.fenced.map(
    (row) => `<article><p><strong>${escape(view.name(row.device))}</strong> may reach only:</p>
<p>${row.places.map(escape).join(', ')}</p>${button('unlimit', 'Remove this limit', row.device)}</article>`,
  );
  const ideas = view.ideas.map(
    (
      row,
    ) => `<article><p><strong>${escape(view.name(row.device))}</strong> normally reaches only:</p>
<p>${row.places.map(escape).join(', ')}</p>${button('limit', 'Allow only these places', row.device)}</article>`,
  );
  const asks = (status.askFirst || []).map(
    (
      /** @type {string} */ id,
    ) => `<article><p>${escape(id)} was wrong too often, so it asks you first.</p>
${button('trust', 'Let it block automatically again', id)}</article>`,
  );
  const devices = view.devices
    .slice(0, 200)
    .map((id) => `<li><a href="${link(id)}">${escape(view.name(id))}</a></li>`);
  const ready =
    view.readiness && status.dryRun
      ? `<h2>Is it safe to turn on?</h2><p class="banner"><strong>${view.readiness.ready ? 'Ready' : 'Not yet'}.</strong> ${escape(view.readiness.message)}</p>`
      : '';
  const part = (/** @type {string} */ title, /** @type {string[]} */ rows) =>
    rows.length > 0 ? `<h2>${title}</h2>${rows.join('')}` : '';
  const notices = view.stories.map(({ head, rest }) => {
    const more = rest.map(
      (row) => `<li>${escape(row.message)} <span class="small">${ago(now - row.ts)}</span></li>`,
    );
    const about = head.device ? ` about ${escape(view.name(head.device))}` : '';
    const list =
      more.length > 0
        ? `<details><summary>${more.length} more${about}</summary><ul>${more.join('')}</ul></details>`
        : '';
    return `<article${head.urgent ? ' class="urgent"' : ''}><p>${escape(head.message)}</p>
<p class="small">${ago(now - head.ts)}</p>${list}</article>`;
  });
  const first = view.first.map((row) => {
    let more = '';
    if (row.kind === 'answer') more = ' <a href="#waiting">Answer below</a>';
    else if (row.device !== null) more = ` <a href="${link(row.device)}">What to do</a>`;
    return `<li>${escape(row.text)}${more}</li>`;
  });
  return layout(
    `${view.flash ? `<p class="banner" role="status">${escape(view.flash)}</p>` : ''}
<p class="banner">${state(status)}</p>
${view.person.role === 'viewer' ? '<p>You can look, but not change anything.</p>' : ''}
${status.paused ? button('resume', 'Resume automatic blocking') : ''}
${status.started ? button('stop', 'Turn blocking off and remove all blocks') : button('start', 'Turn blocking on')}
${view.problems.map((row) => `<p class="banner" role="alert">An alert by ${escape(row.name)} could not be sent, ${ago(now - row.ts)}.</p>`).join('')}
<h2>Do this first</h2>${first.length > 0 ? `<ol>${first.join('')}</ol>` : '<p>Nothing needs you now.</p>'}
<h2>Blocked or slowed now</h2>${active.join('') || '<p>Nothing is blocked.</p>'}
<h2 id="waiting">Waiting for you</h2>${questions.join('') || '<p>Nothing is waiting.</p>'}
${ready}${part('Devices you refused', refused)}${part('Limited devices', fenced)}
${part('Devices you could limit', ideas)}${part('Asks first', [...asks, ...asksFor])}
<h2>This week</h2><p>${escape(view.summary)}</p>
${devices.length > 0 ? `<h2>Devices</h2><ul>${devices.join('')}</ul>` : ''}
<h2>Messages</h2>${notices.join('') || '<p>No messages yet.</p>'}
${button('test', 'Send a test alert')}
${button('logout', 'Sign out')}`,
    true,
  );
}

/**
 * One device: what it does now, what is normal for it, and what happened.
 * @param {{ device: string, name: string, history: any[], active: any[], habits: any, places: any, signs: string[], advice: (row: any) => string[], label: (id: string) => string, odd: any[], limit: any, now: number, csrf: string, may: (action: string) => boolean }} view
 * @returns {string}
 */
function devicePage(view) {
  const { habits, places, now } = view;
  const list = (/** @type {string[]} */ rows) =>
    `<ul>${rows.map((row) => `<li>${row}</li>`).join('')}</ul>`;
  const usual = [];
  if (habits && habits.days > 0) {
    usual.push(
      `Usual day: ${size(habits.usualBytes)} sent. Highest of the last days: ${size(habits.mostBytes)}. Today: ${size(habits.todayBytes)}.`,
    );
    usual.push(`Active at these hours: ${habits.hours.map(clock).join(', ')}.`);
  }
  if (places && places.places.length > 0) {
    usual.push(`Usual places: ${places.places.map(escape).join(', ')}.`);
  }
  if (view.signs.length > 0) {
    usual.push(`Small signs in the last 24 hours: ${view.signs.map(escape).join('; ')}.`);
  }
  for (const row of view.odd) {
    usual.push(
      row.why === 'places'
        ? `Different from ${row.compared} devices of the same kind: only this one contacts ${row.places.map(escape).join(', ')}.`
        : `Different from ${row.compared} devices of the same kind: it sends much more data.`,
    );
  }
  const current = view.active.map(
    (row) =>
      `${escape(row.summary)}. ${endsIn(row.expiresTs - now)}.${proof(row)}${touched(row, view.label)}`,
  );
  if (view.limit) current.push(`May reach only: ${view.limit.places.map(escape).join(', ')}.`);
  const button = buttons(view.csrf, view.may);
  const repair = view.active
    .filter((row) => row.action === 'isolate-device' && view.may('repair'))
    .map((row) =>
      row.repair
        ? `<p>It may reach only ${row.repair.places.map(escape).join(', ')}.</p>${button('endrepair', 'Close repair mode', row.id)}`
        : button(
            'repair',
            'Allow only these servers',
            row.id,
            `<label>To update it while it stays blocked, type the update server of its maker
<input name="places" placeholder="update.maker.com" required maxlength="500"></label>`,
          ),
    );
  // The most serious block decides. "This may be an update" next to an attack misleads.
  const worst =
    view.active.find((row) => row.action === 'isolate-device') ||
    view.active.find((row) => row.action === 'block-destination') ||
    view.active[0];
  const history = view.history.map(
    (row) => `${escape(row.text)}<br><span class="small">${ago(now - row.ts)}</span>`,
  );
  return layout(
    `<p><a href="/">Back</a></p><h2>${escape(view.name)}</h2>
${view.name === view.device ? '' : `<p class="small">${escape(view.device)}</p>`}
<h2>Now</h2>${current.length > 0 ? list(current) : '<p>Not blocked and not limited.</p>'}
${worst ? `<h2>What to do</h2>${steps(view.advice(worst))}` : ''}
${repair.length > 0 ? `<h2>Repair</h2>${repair.join('')}` : ''}
<h2>What is normal for it</h2>${usual.length > 0 ? list(usual) : '<p>hubvik is still learning this.</p>'}
<h2>History</h2>${history.length > 0 ? list(history) : '<p>Nothing happened yet.</p>'}`,
    false,
  );
}

/**
 * @param {any} row
 * @returns {string}
 */
function proof(row) {
  if (!Number.isSafeInteger(row.stopped)) return '';
  const count = row.stopped.toLocaleString('en-US');
  return `<p>Checked in the firewall. It stopped ${count} packet${row.stopped === 1 ? '' : 's'} so far.</p>`;
}

/**
 * Devices that the blocked one contacted.
 * @param {any} row
 * @param {(id: string) => string} name
 * @returns {string}
 */
function touched(row, name) {
  const rows = (row.touched || []).map(
    (/** @type {string} */ id) => `<a href="${link(id)}">${escape(name(id))}</a>`,
  );
  return rows.length > 0
    ? `<p>In the hour before, it contacted ${rows.join(', ')}. Check that too.</p>`
    : '';
}

/**
 * @param {string[]} rows
 * @returns {string}
 */
function steps(rows) {
  return `<ol>${rows.map((row) => `<li>${escape(row)}</li>`).join('')}</ol>`;
}

/**
 * @param {number} bytes
 * @returns {string}
 */
function size(bytes) {
  if (bytes < 1000) return `${Math.round(bytes)} bytes`;
  const units = ['kB', 'MB', 'GB', 'TB'];
  let value = bytes / 1000;
  let i = 0;
  for (; value >= 1000 && i < units.length - 1; i += 1) value /= 1000;
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[i]}`;
}

/**
 * @param {number} hour
 * @returns {string}
 */
function clock(hour) {
  return `${String(hour).padStart(2, '0')}:00`;
}

/**
 * @param {any} row
 * @returns {string}
 */
function internet(row) {
  if (!row.held) return 'It is online.';
  return row.practice ? 'Practice: it is still online.' : 'It is kept off the internet.';
}

/**
 * @param {any} status
 * @returns {string}
 */
function state(status) {
  if (!status.started) return 'Blocking is off.';
  const practice = status.dryRun ? 'Practice mode: nothing is really blocked. ' : '';
  if (status.paused) return `${practice}Automatic blocking is paused. Check your network.`;
  if (status.mode === 'approve') return `${practice}Each block waits for you.`;
  return `${practice}Automatic blocking is on.`;
}

/**
 * @param {number} ms
 * @returns {string}
 */
function endsIn(ms) {
  return `Ends in ${span(Math.max(0, ms))}`;
}

/**
 * @param {number} ms
 * @returns {string}
 */
function ago(ms) {
  return ms < 60_000 ? 'just now' : `${span(ms)} ago`;
}

/**
 * @param {number} ms
 * @returns {string}
 */
function span(ms) {
  const minutes = Math.ceil(ms / 60_000);
  if (minutes < 90) return `${minutes} minute${minutes === 1 ? '' : 's'}`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours} hours` : `${Math.round(hours / 24)} days`;
}

module.exports = { loginPage, mainPage, devicePage, POLICY };

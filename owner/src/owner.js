'use strict';

const http = require('node:http');
const https = require('node:https');
const { randomBytes } = require('node:crypto');
const { Alerts } = require('./alerts');
const { People, may, digest, same } = require('./people');
const { History, weekText } = require('./history');
const { firstSteps, stories } = require('./first');
const { adviceFor } = require('./advice');
const { loginPage, mainPage, devicePage, POLICY } = require('./page');

const HOUR = 3_600_000;
const WEEK = 7 * 24 * HOUR;
const SESSION_MS = 12 * HOUR;
const MAX_SESSIONS = 16;
const MAX_LATER = 100;
/** Devices whose calm messages wait to be joined, and messages for each. */
const MAX_JOINED = 64;
const MAX_JOINED_ROWS = 50;
const LOCK_MS = 15 * 60_000;
const MAX_TRIES = 5;
const MAX_ADDRESSES = 256;
const MAX_BODY = 4096;
const LOOPBACK = Object.freeze(['127.0.0.1', '::1', 'localhost']);

/** What the screen calls on a learner. */
const LEARNER = Object.freeze([
  'confirm',
  'deny',
  'unanswered',
  'readiness',
  'habits',
  'twins',
  'places',
  'devices',
  'clues',
]);

/** What each button does. */
const ACTIONS = Object.freeze({
  undo: 'The block was removed.',
  approve: 'Blocked.',
  reject: 'Not blocked. hubvik will not ask about this again today.',
  confirm: 'Thank you. hubvik will remember that this block was right.',
  deny: 'Thank you. hubvik will remember that this block was a mistake.',
  test: '',
  repair: 'The device may now reach only its update servers.',
  endrepair: 'Repair mode is closed. The device stays blocked until its block ends.',
  resume: 'Automatic blocking is on again.',
  start: 'Blocking is on.',
  stop: 'Blocking is off, and every block was removed.',
  trust: 'hubvik may block this automatically again.',
  welcome: 'Added to your devices.',
  refuse: 'It stays without internet.',
  limit: 'The device may now reach only its usual places.',
  unlimit: 'The limit was removed.',
});

/** Shows the owner what hubvik did, sends alerts, and offers an undo button. */
class Owner {
  /**
   * @param {{ password: string, channels?: any[], name?: string, people?: any[], quiet?: { from: number, to: number }, hourOf?: (ts: number) => number, maxNotices?: number, joinMs?: number, clock?: () => number, retryMs?: number[], sleep?: (ms: number) => Promise<void> }} opts
   */
  constructor(opts) {
    if (!opts) throw new TypeError('password must have at least 12 characters');
    const channels = opts.channels === undefined ? [] : opts.channels;
    if (
      !Array.isArray(channels) ||
      channels.some((row) => !row || typeof row.send !== 'function')
    ) {
      throw new TypeError('channels must be an array of channels');
    }
    const people = opts.people === undefined ? [] : opts.people;
    if (!Array.isArray(people)) throw new TypeError('people must be an array');
    const name = opts.name === undefined ? 'owner' : opts.name;
    this._people = new People([{ name, password: opts.password, role: 'owner' }, ...people]);
    this._quiet = readQuiet(opts.quiet);
    this._hourOf = opts.hourOf || ((/** @type {number} */ ts) => new Date(ts).getHours());
    this._maxNotices = opts.maxNotices === undefined ? 200 : opts.maxNotices;
    if (!Number.isSafeInteger(this._maxNotices) || this._maxNotices < 1) {
      throw new TypeError('maxNotices must be a positive integer');
    }
    this._joinMs = opts.joinMs === undefined ? 0 : opts.joinMs;
    if (!Number.isSafeInteger(this._joinMs) || this._joinMs < 0 || this._joinMs > HOUR) {
      throw new TypeError('joinMs must be 0 to 3600000');
    }
    /** @type {Map<string, { until: number, rows: any[] }>} */
    this._joined = new Map();
    this._clock = opts.clock || Date.now;
    this._history = new History();
    this._summaryTs = this._clock();
    /** Calm alerts that wait for the morning. @type {any[]} */
    this._later = [];
    /** @type {any} */
    this._enforcer = null;
    /** @type {any} */
    this._learner = null;
    /** @type {any} */
    this._fence = null;
    /** @type {any[]} */
    this._notices = [];
    /** @type {Map<string, { name: string, ts: number, error: string }>} */
    this._problems = new Map();
    /** @type {Map<string, { until: number, csrf: string, flash: string, person: { name: string, role: string } }>} */
    this._sessions = new Map();
    /** @type {Map<string, { count: number, until: number }>} */
    this._tries = new Map();
    /** @type {Set<string>} */
    this._hosts = new Set(LOOPBACK);
    this._alerts = new Alerts({
      channels,
      maxQueue: 100,
      retryMs: opts.retryMs,
      sleep: opts.sleep,
      onFail: (name, err) => this._failed(name, err),
    });
    /** Pass this to `createEnforcer` as `onNotify`. */
    this.notify = this.notify.bind(this);
    /** Pass this to the enforcer, the fence, and the groups as `onAudit`. */
    this.record = this.record.bind(this);
    /** An `http` request handler, for a host that has its own server. */
    this.handler = this.handler.bind(this);
  }

  /**
   * @param {any} enforcer
   * @param {{ learner?: any, fence?: any, nameOf?: (device: string) => string | null | undefined }} [opts]
   * @returns {void}
   */
  attach(enforcer, opts = {}) {
    if (!enforcer || typeof enforcer.undo !== 'function')
      throw new TypeError('enforcer is invalid');
    if (opts.learner && LEARNER.some((name) => typeof opts.learner[name] !== 'function')) {
      throw new TypeError('learner is invalid');
    }
    this._enforcer = enforcer;
    if (opts.fence && typeof opts.fence.allowOnly !== 'function') {
      throw new TypeError('fence is invalid');
    }
    this._learner = opts.learner || null;
    this._fence = opts.fence || null;
    this._nameOf = opts.nameOf;
  }

  /**
   * Keep one notice for the screen and send it to every channel.
   * @param {any} notice
   * @returns {void}
   */
  notify(notice) {
    this._notices.push({ ...notice });
    if (this._notices.length > this._maxNotices) this._notices.shift();
    if (!this._isJoined(notice)) this._deliver({ ...notice });
  }

  /**
   * @param {any} notice
   * @returns {void}
   */
  _deliver(notice) {
    if (notice.urgent || !this._isQuiet()) return this._alerts.send(notice);
    this._later.push(notice);
    if (this._later.length > MAX_LATER) this._later.shift();
  }

  /**
   * With `joinMs`, calm messages that follow another one about the same device wait
   * and arrive as one. An urgent message never waits.
   * @param {any} notice
   * @returns {boolean} true when this message waits
   */
  _isJoined(notice) {
    const { device, urgent } = notice;
    if (this._joinMs === 0 || typeof device !== 'string') return false;
    const row = this._joined.get(device);
    if (row && !urgent) {
      if (row.rows.length < MAX_JOINED_ROWS) row.rows.push({ ...notice });
      return true;
    }
    if (row) return false;
    if (this._joined.size >= MAX_JOINED) this._sendJoined([...this._joined.keys()][0]);
    this._joined.set(device, { until: this._clock() + this._joinMs, rows: [] });
    return false;
  }

  /**
   * @param {string} device
   * @returns {void}
   */
  _sendJoined(device) {
    const rows = this._joined.get(device)?.rows || [];
    this._joined.delete(device);
    if (rows.length === 0) return;
    if (rows.length === 1) return this._deliver(rows[0]);
    const list = rows.map((row) => `- ${row.message}`).join('\n');
    const message = `${rows.length} more messages about ${this._label(device)}.\n${list}`;
    this._deliver({ ts: this._clock(), kind: 'summary', urgent: false, device, message });
  }

  /**
   * Remember one audit entry for the device pages and the weekly summary.
   * @param {any} entry
   * @returns {void}
   */
  record(entry) {
    this._history.add(entry);
  }

  /**
   * Call this from a timer, about every minute. It sends the weekly summary, joined
   * messages, and after the quiet hours the alerts that waited.
   * @returns {void}
   */
  tick() {
    const now = this._clock();
    for (const [device, row] of [...this._joined]) if (row.until <= now) this._sendJoined(device);
    if (this._isQuiet()) return;
    if (this._later.length > 0) {
      const rows = this._later.splice(0);
      const head = rows.length === 1 ? '1 message waited' : `${rows.length} messages waited`;
      const list = rows.map((row) => `- ${row.message}`).join('\n');
      const message = `${head} during your quiet hours.\n${list}`;
      this._alerts.send({ ts: now, kind: 'summary', urgent: false, message });
    }
    if (now - this._summaryTs < WEEK) return;
    this._summaryTs = now;
    this.notify({ ts: now, kind: 'summary', urgent: false, message: this.summary() });
  }

  /**
   * The last 7 days in plain words.
   * @returns {string}
   */
  summary() {
    const waiting =
      (this._enforcer ? this._enforcer.pending().length : 0) +
      (this._fence
        ? this._fence.waiting().filter((/** @type {any} */ row) => !row.refused).length
        : 0);
    return weekText(this._history.week(this._clock()), waiting);
  }

  /**
   * What to store across a restart: messages, device history, and waiting alerts.
   * @returns {any}
   */
  checkpoint() {
    return {
      v: 1,
      notices: this._notices.map((row) => ({ ...row })),
      later: [...this._later, ...[...this._joined.values()].flatMap((row) => row.rows)]
        .slice(-MAX_LATER)
        .map((row) => ({ ...row })),
      summaryTs: this._summaryTs,
      history: this._history.save(),
    };
  }

  /**
   * Load a checkpoint. One bad row rejects the whole document.
   * @param {any} data
   * @returns {void}
   */
  restore(data) {
    const isNotice = (/** @type {any} */ row) =>
      row && Number.isFinite(row.ts) && typeof row.message === 'string';
    if (
      !data ||
      data.v !== 1 ||
      !Number.isFinite(data.summaryTs) ||
      ![data.notices, data.later].every((rows) => Array.isArray(rows) && rows.every(isNotice))
    ) {
      throw new TypeError('the owner checkpoint is invalid');
    }
    this._history = History.load(data.history);
    this._notices = data.notices.slice(-this._maxNotices);
    this._later = data.later.slice(-MAX_LATER);
    this._joined.clear();
    this._summaryTs = Math.min(data.summaryTs, this._clock());
  }

  /** @returns {boolean} */
  _isQuiet() {
    if (!this._quiet) return false;
    const hour = this._hourOf(this._clock());
    const { from, to } = this._quiet;
    return from < to ? hour >= from && hour < to : hour >= from || hour < to;
  }

  /**
   * What to do now, most important first, at most 3. Empty when nothing needs you.
   * @returns {{ text: string, device: string | null, kind: 'check' | 'look' | 'answer' }[]}
   */
  next() {
    const enforcer = this._enforcer;
    const learner = this._learner;
    return firstSteps({
      status: enforcer ? enforcer.status() : {},
      active: enforcer ? enforcer.active() : [],
      pending: enforcer ? enforcer.pending() : [],
      notices: this.notices(),
      problems: [...this._problems.values()],
      unanswered: this._unanswered(),
      waiting: this._fence ? this._fence.waiting() : [],
      clues: learner
        ? learner
            .devices()
            .map((/** @type {string} */ id) => learner.clues(id))
            .filter((/** @type {any} */ row) => row.several)
        : [],
      name: (id) => this._label(id),
      now: this._clock(),
    });
  }

  /** Newest first. @returns {any[]} */
  notices() {
    return this._notices.map((row) => ({ ...row })).reverse();
  }

  /** Resolves when every waiting alert was sent or given up. */
  async settled() {
    await this._alerts.settled();
  }

  /**
   * Open the screen. Only this computer can reach it unless `host` and `hosts`
   * say otherwise. With `tls` the connection is encrypted. See `createCertificate`.
   * @param {{ port?: number, host?: string, hosts?: string[], tls?: { key: string, cert: string } }} [opts]
   * @returns {Promise<{ port: number, close: () => Promise<void> }>}
   */
  async listen(opts = {}) {
    const host = opts.host === undefined ? '127.0.0.1' : opts.host;
    const hosts = opts.hosts === undefined ? [] : opts.hosts;
    if (!Array.isArray(hosts) || hosts.some((row) => typeof row !== 'string' || row === '')) {
      throw new TypeError('hosts must be an array of names');
    }
    if (!LOOPBACK.includes(host) && hosts.length === 0) {
      throw new TypeError('a screen that other devices can open needs hosts, the names they use');
    }
    for (const row of hosts) this._hosts.add(row.toLowerCase());
    const limits = { requestTimeout: 10_000 };
    const server = opts.tls
      ? https.createServer(
          { ...limits, key: opts.tls.key, cert: opts.tls.cert, minVersion: 'TLSv1.2' },
          this.handler,
        )
      : http.createServer(limits, this.handler);
    server.maxConnections = 64;
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(opts.port === undefined ? 8787 : opts.port, host, () => resolve(undefined));
    });
    const address = /** @type {import('node:net').AddressInfo} */ (server.address());
    return {
      port: address.port,
      close: () =>
        new Promise((resolve) => {
          server.close(() => resolve(undefined));
          server.closeAllConnections();
        }),
    };
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @returns {Promise<void>}
   */
  async handler(req, res) {
    try {
      await this._route(req, res);
    } catch {
      if (!res.headersSent) send(res, 500, 'Something went wrong.');
      else res.end();
    }
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @returns {Promise<void>}
   */
  async _route(req, res) {
    // Another website can point its own name at this computer. Its Host differs.
    if (!this._hosts.has(hostName(req.headers.host))) return send(res, 421, 'Unknown host name.');
    const path = String(req.url).split('?')[0];
    const session = this._session(req);
    if (req.method === 'GET' && path === '/') {
      return send(res, 200, session ? this._main(session) : loginPage(''));
    }
    if (req.method === 'GET' && path === '/device') {
      if (!session) return redirect(res);
      const device = new URLSearchParams(String(req.url).split('?')[1]).get('id') || '';
      return send(res, 200, this._device(device, session));
    }
    if (req.method !== 'POST') return send(res, 404, 'Not found.');
    const origin = req.headers.origin;
    if (origin !== undefined && !this._sameOrigin(origin, req.headers.host)) {
      return send(res, 403, 'This request came from another website.');
    }
    const form = await readForm(req);
    if (!form) return send(res, 413, 'The request is too large.');
    if (path === '/login') return this._login(req, res, form);
    if (!session) return redirect(res);
    if (!same(digest(form.get('csrf') || ''), digest(session.csrf))) {
      return send(res, 403, 'The page is out of date. Open it again.');
    }
    const action = path.slice(1);
    if (action === 'logout') {
      this._sessions.delete(sessionId(req));
      return redirect(res, 'hubvik=; Max-Age=0');
    }
    if (!Object.hasOwn(ACTIONS, action)) return send(res, 404, 'Not found.');
    if (!may(session.person.role, action)) return send(res, 403, 'You may only look.');
    session.flash = await this._act(action, form, session.person.name);
    return redirect(res);
  }

  /**
   * @param {string} action
   * @param {URLSearchParams} form
   * @param {string} by
   * @returns {Promise<string>}
   */
  async _act(action, form, by) {
    if (action === 'test') return this._test(by);
    const id = form.get('id') || '';
    const [learner, fence, enforcer] = [this._learner, this._fence, this._enforcer];
    /** @type {Record<string, () => unknown>} */
    const work = {
      undo: () => enforcer.undo(id, { by }),
      approve: () => enforcer.approve(id, { by }),
      reject: () => enforcer.reject(id, { by }),
      resume: () => enforcer.resume({ by }),
      trust: () => {
        const [detector, ...device] = id.split('|');
        const one = device.length > 0 ? { device: device.join('|') } : {};
        return enforcer.allowAuto(detector, { by, ...one });
      },
      confirm: () => learner.confirm(id, { by }),
      deny: () => learner.deny(id, { by }),
      repair: () => {
        const places = (form.get('places') || '').split(/[\s,]+/).filter(Boolean);
        return enforcer.repair(id, { by, places });
      },
      endrepair: () => enforcer.endRepair(id, { by }),
      welcome: () => fence.welcome(id, { by }),
      refuse: () => fence.refuse(id, { by }),
      unlimit: () => fence.allowAll(id, { by }),
      limit: () => {
        const found = learner.places(id);
        if (!found || !found.ready) throw new Error('not ready');
        return fence.allowOnly(id, found.places, { by });
      },
      start: () => Promise.all([enforcer.start(), fence && fence.start()]),
      stop: () => Promise.all([enforcer.stop({ by }), fence && fence.stop({ by })]),
    };
    if (!enforcer) return 'hubvik is not connected yet.';
    try {
      await work[action]();
      return /** @type {Record<string, string>} */ (ACTIONS)[action];
    } catch (err) {
      return explain(/** @type {any} */ (err).code);
    }
  }

  /**
   * Send a test alert by every channel, and say which ones worked.
   * @param {string} by
   * @returns {Promise<string>}
   */
  async _test(by) {
    const message = `This is a test alert from hubvik, sent by ${by}. If you can read it, alerts work.`;
    const notice = { ts: this._clock(), kind: 'test', urgent: true, message };
    const rows = await this._alerts.test(notice);
    if (rows.length === 0) return 'No alert is set up. Add a phone, email, or webhook channel.';
    const names = (/** @type {boolean} */ ok) =>
      rows.filter((row) => row.ok === ok).map((row) => row.name);
    const [good, bad] = [names(true), names(false)];
    const sent = good.length > 0 ? `Sent by ${good.join(', ')}. Check that it arrived.` : '';
    return `${sent}${bad.length > 0 ? ` Could not send by ${bad.join(', ')}.` : ''}`.trim();
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   * @param {URLSearchParams} form
   */
  _login(req, res, form) {
    const now = this._clock();
    const from = String(req.socket.remoteAddress);
    const tries = this._tries.get(from);
    if (tries && tries.until <= now) this._tries.delete(from);
    else if (tries && tries.count >= MAX_TRIES) {
      return send(res, 429, loginPage('Too many tries. Wait 15 minutes.'));
    }
    const person = this._people.find(form.get('password') || '');
    if (!person) {
      const count = (this._tries.get(from)?.count || 0) + 1;
      cap(this._tries, MAX_ADDRESSES - 1);
      this._tries.set(from, { count, until: now + LOCK_MS });
      return send(res, 401, loginPage('That password is not right.'));
    }
    this._tries.delete(from);
    for (const [id, row] of [...this._sessions]) if (row.until <= now) this._sessions.delete(id);
    cap(this._sessions, MAX_SESSIONS - 1);
    const id = randomBytes(32).toString('hex');
    const csrf = randomBytes(32).toString('hex');
    this._sessions.set(id, { until: now + SESSION_MS, csrf, flash: '', person });
    // Over an encrypted connection the browser must never send it in the open.
    const secure = 'encrypted' in req.socket ? '; Secure' : '';
    return redirect(res, `hubvik=${id}; Max-Age=${SESSION_MS / 1000}${secure}`);
  }

  /**
   * @param {any} session
   * @returns {string}
   */
  _main(session) {
    const enforcer = this._enforcer;
    const { flash, csrf, person } = session;
    session.flash = '';
    return mainPage({
      status: enforcer ? enforcer.status() : { started: false },
      active: enforcer ? enforcer.active() : [],
      pending: enforcer ? enforcer.pending() : [],
      first: this.next(),
      stories: stories(this.notices().slice(0, 100)),
      problems: [...this._problems.values()],
      canConfirm: this._learner !== null,
      summary: this.summary(),
      readiness: this._learner ? this._learner.readiness() : null,
      unanswered: this._unanswered(),
      devices: this._known(),
      person,
      may: (/** @type {string} */ action) => may(person.role, action),
      name: (/** @type {string} */ id) => this._label(id),
      ...this._devices(),
      flash,
      csrf,
      now: this._clock(),
    });
  }

  /**
   * Blocks that ended with no answer. An answer teaches the learner.
   * @returns {any[]}
   */
  _unanswered() {
    if (!this._learner) return [];
    const active = new Set(this._enforcer?.active().map((/** @type {any} */ row) => row.id));
    return this._learner
      .unanswered()
      .filter((/** @type {any} */ row) => !active.has(row.id))
      .slice(0, 20);
  }

  /** Every device with something to show, by name. @returns {string[]} */
  _known() {
    const ids = new Set([
      ...this._history.devices.keys(),
      ...(this._learner ? this._learner.devices() : []),
    ]);
    return [...ids].sort((a, b) => this._label(a).localeCompare(this._label(b)));
  }

  /**
   * @param {string} device
   * @returns {string}
   */
  _label(device) {
    try {
      return String((this._nameOf && this._nameOf(device)) || device).slice(0, 256);
    } catch {
      return device;
    }
  }

  /**
   * @param {string} device
   * @param {any} session
   * @returns {string}
   */
  _device(device, session) {
    const learner = this._learner;
    const fenced = this._fence ? this._fence.fenced() : [];
    return devicePage({
      device,
      name: this._label(device),
      history: this._history.of(device),
      active: this._enforcer
        ? this._enforcer.active().filter((/** @type {any} */ row) => row.device === device)
        : [],
      habits: learner ? learner.habits(device) : null,
      places: learner ? learner.places(device) : null,
      signs: learner ? learner.clues(device).signs : [],
      advice: adviceFor,
      label: (/** @type {string} */ id) => this._label(id),
      odd: learner ? learner.twins().filter((/** @type {any} */ row) => row.device === device) : [],
      limit: fenced.find((/** @type {any} */ row) => row.device === device) || null,
      now: this._clock(),
      csrf: session.csrf,
      may: (/** @type {string} */ action) => may(session.person.role, action),
    });
  }

  /**
   * What the screen shows about new and limited devices.
   * @returns {{ waiting: any[], fenced: any[], ideas: any[] }}
   */
  _devices() {
    if (!this._fence) return { waiting: [], fenced: [], ideas: [] };
    const fenced = this._fence.fenced();
    const limited = new Set(fenced.map((/** @type {any} */ row) => row.device));
    /** @type {any[]} */
    const ideas = [];
    for (const device of this._learner ? this._learner.devices() : []) {
      if (ideas.length === 50) break;
      if (limited.has(device)) continue;
      const found = this._learner.places(device);
      if (found && found.ready) ideas.push(found);
    }
    const practice = this._fence.status().dryRun;
    const waiting = this._fence.waiting().map((/** @type {any} */ row) => ({ ...row, practice }));
    return { waiting, fenced, ideas };
  }

  /**
   * @param {import('node:http').IncomingMessage} req
   */
  _session(req) {
    const row = this._sessions.get(sessionId(req));
    return row && row.until > this._clock() ? row : null;
  }

  /**
   * @param {string} origin
   * @param {string | undefined} host
   * @returns {boolean}
   */
  _sameOrigin(origin, host) {
    const url = URL.parse(origin);
    return url !== null && url.host === String(host).toLowerCase();
  }

  /** The last failure of each channel, with its error text. @returns {any[]} */
  problems() {
    return [...this._problems.values()].map((row) => ({ ...row }));
  }

  /**
   * @param {string} name
   * @param {any} err
   */
  _failed(name, err) {
    const error = String((err && err.message) || err).slice(0, 256);
    this._problems.set(name, { name: String(name).slice(0, 64), ts: this._clock(), error });
  }
}

/**
 * @param {string | undefined} code
 * @returns {string}
 */
function explain(code) {
  const texts = /** @type {Record<string, string>} */ ({
    BLOCK_NOT_FOUND: 'That block has already ended.',
    PROPOSAL_NOT_FOUND: 'That question is no longer waiting.',
    ENFORCER_NOT_STARTED: 'Blocking is off. Turn it on first.',
    TOO_MANY_ACTIVE: 'Too many blocks are active. Undo one first.',
    TOO_MANY_PER_HOUR: 'Too many blocks this hour. Try again later.',
    DEVICE_NOT_FOUND: 'That device is no longer on this list.',
    DEVICE_IS_PROTECTED: 'That device is on the protected list, so it is not limited.',
    PLACE_IS_INVALID: 'That is not a server name. Type a name such as update.maker.com.',
    RUN_FAILED: 'The firewall command failed. Try again, and check the gateway.',
  });
  return texts[String(code)] || 'That did not work. Try again.';
}

/**
 * Drop the oldest entries until at most `max` are left.
 * @param {Map<string, any>} map
 * @param {number} max
 */
function cap(map, max) {
  for (const key of map.keys()) {
    if (map.size <= max) return;
    map.delete(key);
  }
}

/**
 * @param {any} quiet
 * @returns {{ from: number, to: number } | null}
 */
function readQuiet(quiet) {
  if (quiet === undefined) return null;
  const isHour = (/** @type {any} */ hour) => Number.isInteger(hour) && hour >= 0 && hour < 24;
  if (!quiet || !isHour(quiet.from) || !isHour(quiet.to) || quiet.from === quiet.to) {
    throw new TypeError('quiet needs from and to, two different hours from 0 to 23');
  }
  return { from: quiet.from, to: quiet.to };
}

/**
 * @param {string | undefined} host
 * @returns {string}
 */
function hostName(host) {
  const url = typeof host === 'string' ? URL.parse(`http://${host}`) : null;
  return url ? url.hostname.replace(/^\[|\]$/g, '') : '';
}

/**
 * @param {import('node:http').IncomingMessage} req
 * @returns {string}
 */
function sessionId(req) {
  const found = /(?:^|;\s*)hubvik=([0-9a-f]{64})(?:;|$)/.exec(req.headers.cookie || '');
  return found ? found[1] : '';
}

/**
 * @param {import('node:http').IncomingMessage} req
 * @returns {Promise<URLSearchParams | null>}
 */
async function readForm(req) {
  let body = '';
  req.setEncoding('utf8');
  for await (const chunk of req) {
    body += chunk;
    if (body.length > MAX_BODY) return null;
  }
  return new URLSearchParams(body);
}

/**
 * @param {import('node:http').ServerResponse} res
 * @param {number} status
 * @param {string} body
 */
function send(res, status, body) {
  const html = body.startsWith('<!doctype');
  res.writeHead(status, {
    'content-type': `text/${html ? 'html' : 'plain'}; charset=utf-8`,
    'content-security-policy': POLICY,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'same-origin',
    ...(status === 413 ? { connection: 'close' } : {}),
  });
  res.end(body);
}

/**
 * @param {import('node:http').ServerResponse} res
 * @param {string} [cookie]
 */
function redirect(res, cookie) {
  /** @type {Record<string, string>} */
  const headers = { location: '/', 'cache-control': 'no-store' };
  if (cookie) headers['set-cookie'] = `${cookie}; Path=/; HttpOnly; SameSite=Strict`;
  res.writeHead(303, headers);
  res.end();
}

/**
 * @param {ConstructorParameters<typeof Owner>[0]} opts
 * @returns {Owner}
 */
function createOwner(opts) {
  return new Owner(opts);
}

module.exports = { createOwner };

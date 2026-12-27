'use strict';

const tls = require('node:tls');
const { randomUUID } = require('node:crypto');

const TIMEOUT_MS = 20_000;
const MAX_REPLY = 64 * 1024;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Phone messages through an ntfy server. The owner installs the ntfy app and
 * subscribes to the same topic. Anyone who knows a public topic can read it.
 * @param {{ url: string, token?: string, fetch?: typeof fetch }} opts
 */
function phoneChannel(opts) {
  const url = checkUrl(opts);
  const send = opts.fetch || fetch;
  return {
    name: 'phone',
    /** @param {any} notice */
    async send(notice) {
      /** @type {Record<string, string>} */
      const headers = { title: titleOf(notice), priority: notice.urgent ? '5' : '3' };
      if (opts.token) headers.authorization = `Bearer ${opts.token}`;
      await post(send, url, headers, notice.message);
    },
  };
}

/**
 * JSON to a chat or automation service. `text` holds the message.
 * @param {{ url: string, fetch?: typeof fetch }} opts
 */
function webhookChannel(opts) {
  const url = checkUrl(opts);
  const send = opts.fetch || fetch;
  return {
    name: 'webhook',
    /** @param {any} notice */
    async send(notice) {
      const body = JSON.stringify({ text: notice.message, notice });
      await post(send, url, { 'content-type': 'application/json' }, body);
    },
  };
}

/**
 * Email over SMTP with TLS from the first byte (port 465).
 * @param {{ host: string, port?: number, user: string, password: string, from: string, to: string, connect?: Function, timeoutMs?: number, clock?: () => number }} opts
 */
function emailChannel(opts) {
  if (!opts || typeof opts !== 'object') throw new TypeError('email needs options');
  for (const name of ['host', 'user', 'password', 'from', 'to']) {
    const value = /** @type {any} */ (opts)[name];
    if (typeof value !== 'string' || value === '') throw new TypeError(`email needs ${name}`);
  }
  for (const value of [opts.from, opts.to]) {
    if (value.length > 254 || !/^[^\s<>@,;:"\\]+@[^\s<>@,;:"\\]+$/.test(value)) {
      throw new TypeError('email from and to must each be one plain address');
    }
  }
  const port = opts.port === undefined ? 465 : opts.port;
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('email port');
  const clock = opts.clock || Date.now;
  return {
    name: 'email',
    /** @param {any} notice */
    send(notice) {
      const connect = opts.connect || tls.connect;
      const socket = connect({ host: opts.host, port, servername: opts.host });
      return withSocket(socket, opts.timeoutMs || TIMEOUT_MS, async (command) => {
        const auth = Buffer.from(`\0${opts.user}\0${opts.password}`).toString('base64');
        await command('greeting', null, 220);
        await command('EHLO', 'EHLO hubvik', 250);
        await command('AUTH', `AUTH PLAIN ${auth}`, 235);
        await command('MAIL', `MAIL FROM:<${opts.from}>`, 250);
        await command('RCPT', `RCPT TO:<${opts.to}>`, 250);
        await command('DATA', 'DATA', 354);
        await command('message', `${mail(opts, notice, clock())}\r\n.`, 250);
      });
    },
  };
}

/**
 * @param {any} socket
 * @param {number} timeoutMs
 * @param {(command: (step: string, line: string | null, code: number) => Promise<void>) => Promise<void>} work
 * @returns {Promise<void>}
 */
async function withSocket(socket, timeoutMs, work) {
  let text = '';
  /** @type {Error | null} */
  let broken = null;
  let wake = () => {};
  const fail = (/** @type {Error} */ err) => {
    broken = broken || err;
    wake();
  };
  socket.setEncoding('utf8');
  socket.on('data', (/** @type {string} */ chunk) => {
    text += chunk;
    if (text.length > MAX_REPLY) fail(new Error('the mail server sent too much'));
    wake();
  });
  socket.on('error', fail);
  socket.on('close', () => fail(new Error('the mail server closed the connection')));
  const timer = setTimeout(() => fail(new Error('the mail server took too long')), timeoutMs);
  try {
    await work(async (step, line, code) => {
      if (line !== null) socket.write(`${line}\r\n`);
      for (;;) {
        if (broken) throw broken;
        // The last line of a reply has a space after the code.
        const last = /^(\d{3})(?: .*)?\r?\n/m.exec(text);
        if (last) {
          text = text.slice(last.index + last[0].length);
          // The reply text is left out, because a server may repeat what was sent.
          if (Number(last[1]) !== code) throw new Error(`mail ${step} was refused (${last[1]})`);
          return;
        }
        await new Promise((resolve) => {
          wake = () => resolve(undefined);
        });
      }
    });
    socket.write('QUIT\r\n');
  } finally {
    clearTimeout(timer);
    socket.end();
    socket.destroy();
  }
}

/**
 * Base64 keeps device text out of the headers and out of the SMTP dialogue.
 * @param {{ from: string, to: string }} opts
 * @param {any} notice
 * @param {number} now
 */
function mail(opts, notice, now) {
  const body = Buffer.from(`${notice.message}\n`).toString('base64');
  return [
    `From: hubvik <${opts.from}>`,
    `To: <${opts.to}>`,
    `Subject: ${titleOf(notice)}`,
    `Date: ${new Date(now).toUTCString().replace('GMT', '+0000')}`,
    `Message-ID: <${randomUUID()}@hubvik.invalid>`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    ...(body.match(/.{1,76}/g) || []),
  ].join('\r\n');
}

/**
 * Fixed text only, so nothing from the network reaches a header.
 * @param {any} notice
 * @returns {string}
 */
function titleOf(notice) {
  const titles = /** @type {Record<string, string>} */ ({
    blocked: 'hubvik blocked an attack',
    slowed: 'hubvik slowed a device down',
    'new-device': 'hubvik found a new device',
    'new-device-limit': 'hubvik found many new devices',
    outside: 'hubvik saw a device leave its list',
    'fence-failed': 'hubvik could not limit a device',
    'not-blocked': 'hubvik needs you to check a device',
    ended: 'hubvik ended a block',
    paused: 'hubvik paused automatic blocking',
    repaired: 'hubvik repaired the firewall',
    'check-failed': 'hubvik cannot confirm its blocks',
    disguise: 'hubvik saw a blocked device come back',
    'group-call': 'hubvik saw a device leave its group',
    unusual: 'hubvik saw something unusual',
    summary: 'hubvik summary',
    test: 'hubvik test alert',
  });
  const title = titles[String(notice.kind)] || 'hubvik message';
  return notice.dryRun ? `Practice: ${title}` : title;
}

/**
 * @param {typeof fetch} send
 * @param {string} url
 * @param {Record<string, string>} headers
 * @param {string} body
 */
async function post(send, url, headers, body) {
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  const response = await send(url, { method: 'POST', headers, body, signal, redirect: 'error' });
  if (!response.ok) throw new Error(`the alert service answered ${response.status}`);
}

/**
 * @param {any} opts
 * @returns {string}
 */
function checkUrl(opts) {
  const url = opts && typeof opts.url === 'string' ? URL.parse(opts.url) : null;
  if (!url) throw new TypeError('the alert url is invalid');
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOOPBACK.has(url.hostname))) {
    throw new TypeError('the alert url must start with https://');
  }
  return url.href;
}

module.exports = { phoneChannel, webhookChannel, emailChannel };

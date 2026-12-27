'use strict';

const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const http = require('node:http');
const { createEnforcer, createFence } = require('../../enforce/src/index.js');
const { createLearner } = require('../../learn/src/index.js');
const { createOwner, phoneChannel, webhookChannel, emailChannel } = require('../src/index.js');

const PASSWORD = 'correct horse battery';
const CAM = 'aa:bb:cc:dd:ee:01';
const notice = { ts: 1, kind: 'blocked', urgent: true, dryRun: false, message: 'Blocked: caméra' };

/**
 * One request with full control of the headers.
 * @param {number} port
 * @param {string} method
 * @param {string} path
 * @param {Record<string, string>} [headers]
 * @param {string} [body]
 * @returns {Promise<{ status: number, headers: any, text: string }>}
 */
function ask(port, method, path, headers = {}, body = '') {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        port,
        host: '127.0.0.1',
        method,
        path,
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
      },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => resolve({ status: res.statusCode || 0, headers: res.headers, text }));
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

/**
 * A screen joined to a real enforcer.
 * @param {any} t
 * @param {any} [opts]
 */
async function setup(t, opts = {}) {
  const box = { now: 1_000_000, scripts: /** @type {string[]} */ ([]), fail: false };
  const owner = createOwner({ password: PASSWORD, clock: () => box.now, ...opts.owner });
  const enforcer = createEnforcer({
    dryRun: false,
    run: (/** @type {string} */ script) => {
      if (box.fail) throw new Error('nft');
      box.scripts.push(script);
    },
    clock: () => box.now,
    onNotify: owner.notify,
    protect: { macs: ['aa:bb:cc:dd:ee:fe'] },
  });
  owner.attach(enforcer, opts.attach);
  await enforcer.start();
  const server = await owner.listen({ port: 0 });
  t.after(() => server.close());
  const { port } = server;
  const login = await ask(port, 'POST', '/login', {}, `password=${encodeURIComponent(PASSWORD)}`);
  const cookie = String(login.headers['set-cookie'] || '').split(';')[0];
  const page = async () => (await ask(port, 'GET', '/', { cookie })).text;
  const csrf = (/name="csrf" value="([0-9a-f]+)"/.exec(await page()) || [])[1];
  const press = (/** @type {string} */ action, id = '') =>
    ask(port, 'POST', `/${action}`, { cookie }, `csrf=${csrf}&id=${id}`);
  const attack = async (more = {}) => {
    enforcer.consider({ device: CAM, detector: 'horizontal-scan', ...more });
    await enforcer.settled();
  };
  return { box, owner, enforcer, port, cookie, csrf, page, press, attack, login };
}

test('the owner sees a block and undoes it with one button', async (t) => {
  const { enforcer, page, press, attack } = await setup(t);
  await attack();
  const text = await page();
  assert.match(text, /was scanning for other devices to attack/);
  assert.match(text, /Ends in 10 minutes\. Done automatically/);
  const [row] = enforcer.active();
  assert.strictEqual((await press('undo', row.id)).status, 303);
  assert.deepStrictEqual(enforcer.active(), []);
  assert.strictEqual(enforcer.audit().at(-1).by, 'owner');
  assert.match(await page(), /The block was removed/);
  assert.doesNotMatch(await page(), /The block was removed/);
  await press('undo', row.id);
  assert.match(await page(), /already ended/);
});

test('approve, reject, resume, stop, and start work from the screen', async (t) => {
  const { enforcer, page, press } = await setup(t);
  const hit = (/** @type {string} */ value) => ({
    device: CAM,
    detector: 'threat-intel-match',
    data: { value },
  });
  enforcer.consider(hit('203.0.113.5'));
  enforcer.consider(hit('203.0.113.6'));
  await enforcer.settled();
  const [first, second] = enforcer.pending();
  assert.match(await page(), /Stop aa:bb:cc:dd:ee:01 from reaching 203\.0\.113\.5\?/);
  await press('approve', first.id);
  assert.strictEqual(enforcer.active()[0].approvedBy, 'owner');
  await press('reject', second.id);
  assert.deepStrictEqual(enforcer.pending(), []);
  for (let i = 1; i <= 4; i += 1) {
    enforcer.consider({ device: `aa:bb:cc:dd:ee:1${i}`, detector: 'horizontal-scan' });
  }
  await enforcer.settled();
  assert.match(await page(), /Automatic blocking is paused/);
  await press('resume');
  assert.strictEqual(enforcer.status().paused, false);
  await press('stop');
  assert.match(await page(), /Blocking is off/);
  await press('start');
  assert.strictEqual(enforcer.status().started, true);
});

test('a failed firewall command is explained, not hidden', async (t) => {
  const { box, enforcer, page, press, attack } = await setup(t);
  await attack();
  box.fail = true;
  await press('undo', enforcer.active()[0].id);
  assert.match(await page(), /The firewall command failed/);
  assert.strictEqual(enforcer.active().length, 1);
});

test('the confirm button exists only with a learner, and reaches it', async (t) => {
  /** @type {any[]} */
  const calls = [];
  const learner = createLearner();
  learner.confirm = (/** @type {any} */ ...args) => void calls.push(args);
  const joined = await setup(t, { attach: { learner } });
  await joined.attack();
  assert.match(await joined.page(), /Yes, it was an attack/);
  await joined.press('confirm', 'x-1');
  assert.deepStrictEqual(calls, [['x-1', { by: 'owner' }]]);
  const plain = await setup(t);
  await plain.attack();
  assert.doesNotMatch(await plain.page(), /it was an attack/);
});

test('the whole circle: undo teaches, places are learned, and one button limits', async (t) => {
  const DAY = 86_400_000;
  /** @type {string[]} */
  const scripts = [];
  let now = 0;
  const fence = createFence({
    dryRun: false,
    run: (/** @type {string} */ script) => void scripts.push(script),
    protect: { macs: ['aa:bb:cc:dd:ee:fe'] },
    newDevices: 'hold',
    known: [CAM],
    clock: () => now,
  });
  const learner = createLearner({ clock: () => now });
  const { enforcer, page, press } = await setup(t, { attach: { learner, fence } });
  await fence.start();
  const both = (/** @type {any} */ event) => {
    learner.observe(event);
    fence.observe(event);
  };
  const answers = [{ type: 'A', value: '203.0.113.7' }];
  for (let day = 0; day < 8; day += 1) {
    both({ type: 'dns', device: CAM, ts: now, qname: 'api.maker.example', answers });
    both({ type: 'flow', direction: 'out', device: CAM, ts: now, dstIp: '203.0.113.7' });
    if (day === 3) assert.doesNotMatch(await page(), /Allow only these places/);
    now += DAY;
  }
  assert.match(await page(), /normally reaches only:<\/p>\s*<p>api\.maker\.example/);
  await press('limit', CAM);
  assert.deepStrictEqual(fence.fenced()[0].places, ['api.maker.example']);
  assert.match(await page(), /may reach only/);
  await press('unlimit', CAM);
  assert.deepStrictEqual(fence.fenced(), []);

  const guest = 'aa:bb:cc:dd:ee:77';
  both({ type: 'flow', direction: 'out', device: guest, ts: now, dstIp: '203.0.113.7' });
  assert.match(await page(), /New device: aa:bb:cc:dd:ee:77[^]*It is kept off the internet/);
  await press('refuse', guest);
  assert.match(await page(), /You said it is not yours/);
  await press('welcome', guest);
  assert.deepStrictEqual(fence.waiting(), []);

  enforcer.askFirst('horizontal-scan', { by: 'learner' });
  assert.match(await page(), /horizontal-scan was wrong too often/);
  await press('trust', 'horizontal-scan');
  assert.deepStrictEqual(enforcer.status().askFirst, []);

  await press('stop');
  assert.match(scripts.at(-1) || '', /delete table inet hubvik_fence/);
  await press('limit', 'nobody');
  assert.match(await page(), /That did not work/);
});

test('practice mode never claims that a new device is offline', async (t) => {
  const fence = createFence({ newDevices: 'hold', known: [] });
  const { page } = await setup(t, { attach: { fence } });
  fence.observe({ type: 'flow', direction: 'out', device: CAM, dstIp: '203.0.113.7' });
  assert.match(await page(), /Practice: it is still online/);
});

test('nothing is shown or done without the password', async (t) => {
  const { port, enforcer, attack, csrf } = await setup(t);
  await attack();
  const { id } = enforcer.active()[0];
  const page = await ask(port, 'GET', '/');
  assert.match(page.text, /Password/);
  assert.doesNotMatch(page.text, /scanning/);
  for (const cookie of ['', 'hubvik=x', `hubvik=${'a'.repeat(64)}`]) {
    await ask(port, 'POST', '/undo', { cookie }, `csrf=${csrf}&id=${id}`);
  }
  assert.strictEqual(enforcer.active().length, 1);
});

test('another website cannot press a button', async (t) => {
  const { port, cookie, csrf, enforcer, attack } = await setup(t);
  await attack();
  const body = `csrf=${csrf}&id=${enforcer.active()[0].id}`;
  const status = async (/** @type {Record<string, string>} */ headers, text = body) =>
    (await ask(port, 'POST', '/undo', { cookie, ...headers }, text)).status;
  assert.strictEqual(await status({ origin: 'https://evil.example' }), 403);
  assert.strictEqual(await status({ origin: 'null' }), 403);
  assert.strictEqual(await status({ host: 'evil.example' }), 421);
  assert.strictEqual(await status({}, 'csrf=wrong&id=1'), 403);
  assert.strictEqual(enforcer.active().length, 1);
  assert.strictEqual(await status({ origin: `http://127.0.0.1:${port}` }), 303);
  assert.strictEqual(enforcer.active().length, 0);
});

test('guessing the password is slowed down', async (t) => {
  const { box, port } = await setup(t);
  const attempt = async (/** @type {string} */ value) =>
    (await ask(port, 'POST', '/login', {}, `password=${encodeURIComponent(value)}`)).status;
  for (let i = 0; i < 5; i += 1) assert.strictEqual(await attempt(`guess ${i}`), 401);
  assert.strictEqual(await attempt(PASSWORD), 429);
  box.now += 15 * 60_000;
  assert.strictEqual(await attempt(PASSWORD), 303);
});

test('device text cannot become part of the page, and no script may run', async (t) => {
  const { owner, port, cookie, login } = await setup(t);
  owner.notify({ ...notice, message: '<script>alert(1)</script><img src=x onerror="a">' });
  const page = await ask(port, 'GET', '/', { cookie });
  assert.doesNotMatch(page.text, /<script|<img/);
  assert.match(page.text, /&lt;script&gt;/);
  assert.match(page.headers['content-security-policy'], /default-src 'none'/);
  assert.doesNotMatch(page.headers['content-security-policy'], /unsafe/);
  assert.match(String(login.headers['set-cookie']), /HttpOnly; SameSite=Strict/);
  assert.match(page.text, /:root\{[^}]*background:#fff;color:#1a1a1a\}/, 'readable everywhere');
});

test('sessions end, sign out works, and odd requests are refused', async (t) => {
  const { box, port, cookie, page, press } = await setup(t);
  assert.strictEqual((await ask(port, 'GET', '/x', { cookie })).status, 404);
  assert.strictEqual((await press('constructor')).status, 404);
  assert.strictEqual((await ask(port, 'POST', '/login', {}, 'a'.repeat(9000))).status, 413);
  box.now += 13 * 3_600_000;
  assert.match(await page(), /Password/);
  const again = await setup(t);
  await again.press('logout');
  assert.match(await again.page(), /Password/);
});

test('memory stays bounded', async (t) => {
  const { owner, port } = await setup(t, { owner: { maxNotices: 3 } });
  for (let i = 0; i < 9; i += 1) owner.notify({ ...notice, message: `m${i}` });
  assert.deepStrictEqual(
    owner.notices().map((/** @type {any} */ row) => row.message),
    ['m8', 'm7', 'm6'],
  );
  for (let i = 0; i < 20; i += 1) {
    await ask(port, 'POST', '/login', {}, `password=${encodeURIComponent(PASSWORD)}`);
  }
  assert.ok(/** @type {any} */ (owner)._sessions.size <= 16);
});

test('bad options are refused', async () => {
  for (const opts of [
    undefined,
    {},
    { password: 'short' },
    { password: PASSWORD, channels: [{}] },
    { password: PASSWORD, name: ' ' },
    { password: PASSWORD, maxNotices: 0 },
  ]) {
    assert.throws(() => createOwner(/** @type {any} */ (opts)), TypeError);
  }
  const owner = createOwner({ password: PASSWORD });
  assert.throws(() => owner.attach({}), TypeError);
  const enforcer = { undo() {} };
  assert.throws(() => owner.attach(enforcer, { fence: {} }), TypeError);
  assert.throws(() => owner.attach(enforcer, { learner: {} }), TypeError);
  await assert.rejects(owner.listen({ host: '0.0.0.0' }), /needs hosts/);
  for (const url of ['nope', 'http://example.com/x', 'file:///etc/passwd']) {
    assert.throws(() => phoneChannel({ url }), TypeError);
    assert.throws(() => webhookChannel({ url }), TypeError);
  }
});

test('a failing channel is retried, then shown, and does not hold up another', async (t) => {
  /** @type {string[]} */
  const good = [];
  /** @type {number[]} */
  const waits = [];
  let tries = 0;
  const { owner, page } = await setup(t, {
    owner: {
      sleep: async (/** @type {number} */ ms) => void waits.push(ms),
      channels: [
        {
          name: 'broken',
          send() {
            tries += 1;
            throw new Error('secret detail');
          },
        },
        { name: 'good', send: (/** @type {any} */ row) => void good.push(row.message) },
      ],
    },
  });
  owner.notify(notice);
  await owner.settled();
  assert.strictEqual(tries, 4);
  assert.deepStrictEqual(waits, [1_000, 10_000, 60_000]);
  assert.deepStrictEqual(good, [notice.message]);
  const text = await page();
  assert.match(text, /An alert by broken could not be sent/);
  assert.doesNotMatch(text, /secret detail/);
});

test('urgent alerts go first, and a full queue drops a calm one', async () => {
  /** @type {string[]} */
  const sent = [];
  const channel = {
    name: 'c',
    send: async (/** @type {any} */ row) => void sent.push(row.message),
  };
  const owner = createOwner({ password: PASSWORD, channels: [channel] });
  for (let i = 0; i < 100; i += 1) owner.notify({ ...notice, urgent: false, message: `calm${i}` });
  owner.notify({ ...notice, message: 'urgent' });
  await owner.settled();
  assert.strictEqual(sent[0], 'urgent');
  assert.strictEqual(sent[1], 'calm1');
  assert.strictEqual(sent.length, 100);
});

test('phone and webhook alerts carry the message', async () => {
  /** @type {any[]} */
  const calls = [];
  const fake = /** @type {any} */ (
    async (/** @type {any} */ ...args) => {
      calls.push(args);
      return { ok: calls.length < 3, status: 500 };
    }
  );
  await phoneChannel({ url: 'https://ntfy.example/t', token: 'k', fetch: fake }).send(notice);
  const hook = webhookChannel({ url: 'https://chat.example/h', fetch: fake });
  await hook.send({ ...notice, dryRun: true });
  assert.strictEqual(calls[0][1].body, notice.message);
  assert.strictEqual(calls[0][1].headers.priority, '5');
  assert.strictEqual(calls[0][1].headers.authorization, 'Bearer k');
  assert.strictEqual(calls[0][1].redirect, 'error');
  assert.strictEqual(JSON.parse(calls[1][1].body).text, notice.message);
  await assert.rejects(async () => hook.send(notice), /answered 500/);
});

/**
 * A mail server that answers each command from `replies`.
 * @param {any} t
 * @param {Record<string, string>} replies
 */
async function mailServer(t, replies) {
  const seen = { text: '' };
  const server = net.createServer((socket) => {
    let data = false;
    socket.on('error', () => {});
    socket.write('220 hi\r\n');
    socket.on('data', (chunk) => {
      const text = String(chunk);
      seen.text += text;
      if (data) {
        if (!text.endsWith('\r\n.\r\n')) return;
        data = false;
        socket.write('250 ok\r\n');
        return;
      }
      const word = text.slice(0, 4);
      data = word === 'DATA';
      if (word !== 'QUIT') socket.write(replies[word] || '250 ok\r\n');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)));
  t.after(() => server.close());
  const { port } = /** @type {any} */ (server.address());
  const channel = (more = {}) =>
    emailChannel({
      host: '127.0.0.1',
      port,
      user: 'me',
      password: 'hidden-word',
      from: 'a@example.com',
      to: 'b@example.com',
      connect: (/** @type {any} */ opts) => net.connect(opts),
      clock: () => 0,
      ...more,
    });
  return { seen, channel };
}

const REPLIES = {
  EHLO: '250-hello\r\n250-SIZE 1000\r\n250 AUTH PLAIN\r\n',
  AUTH: '235 ok\r\n',
  DATA: '354 go\r\n',
};

test('an email is delivered over a real socket, and device text stays encoded', async (t) => {
  const { seen, channel } = await mailServer(t, REPLIES);
  const evil = 'cam\r\n.\r\nMAIL FROM:<x@y>\r\nBcc: z@example.com é';
  await channel().send({ ...notice, message: evil });
  assert.match(seen.text, /Subject: hubvik blocked an attack\r\n/);
  assert.match(seen.text, /Date: Thu, 01 Jan 1970 00:00:00 \+0000\r\n/);
  assert.doesNotMatch(seen.text, /Bcc|x@y/);
  const body = seen.text.split('base64\r\n\r\n')[1].split('\r\n.\r\n')[0];
  assert.strictEqual(Buffer.from(body, 'base64').toString(), `${evil}\n`);
});

test('mail errors never contain the password', async (t) => {
  const refused = await mailServer(t, { ...REPLIES, AUTH: '535 no hidden-word\r\n' });
  await assert.rejects(refused.channel().send(notice), (/** @type {any} */ err) => {
    assert.strictEqual(err.message, 'mail AUTH was refused (535)');
    return true;
  });
  const silent = await mailServer(t, { ...REPLIES, EHLO: '250-wait\r\n' });
  await assert.rejects(silent.channel({ timeoutMs: 30 }).send(notice), /took too long/);
  for (const bad of [{ to: 'a@b\r\nx' }, { to: 'a@b,c@d' }, { user: '' }, { port: 0 }]) {
    assert.throws(() => refused.channel(bad), TypeError);
  }
});

test('the ESM entry exports the same functions', async () => {
  const esm = await import('../src/index.mjs');
  const cjs = require('../src/index.js');
  for (const name of Object.keys(cjs))
    assert.strictEqual(/** @type {any} */ (esm)[name], cjs[name]);
});

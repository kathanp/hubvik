'use strict';

const test = require('node:test');
const assert = require('node:assert');
const https = require('node:https');
const http = require('node:http');
const { X509Certificate, createPrivateKey } = require('node:crypto');
const { createEnforcer, createFence } = require('../../enforce/src/index.js');
const { createLearner } = require('../../learn/src/index.js');
const { createOwner, createCertificate } = require('../src/index.js');

const PASSWORD = 'correct horse battery';
const CAM = 'aa:bb:cc:dd:ee:01';
const NEW = 'aa:bb:cc:dd:ee:77';
const DAY = 86_400_000;
const HOUR = 3_600_000;
const PEOPLE = [
  { name: 'kim', password: 'kim has a password', role: 'helper' },
  { name: 'grandpa', password: 'grandpa looks only', role: 'viewer' },
];

/**
 * @param {any} client `http` or `https`
 * @param {any} options
 * @param {string} [body]
 * @returns {Promise<{ status: number, headers: any, text: string }>}
 */
function ask(client, options, body = '') {
  return new Promise((resolve, reject) => {
    const headers = { 'content-type': 'application/x-www-form-urlencoded', ...options.headers };
    const req = client.request(
      { host: '127.0.0.1', ...options, headers },
      (/** @type {any} */ res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (/** @type {string} */ chunk) => (text += chunk));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

/**
 * The whole set: engine side, learner, fence, and screen.
 * @param {any} t
 * @param {any} [opts]
 */
async function setup(t, opts = {}) {
  const box = {
    now: 100 * DAY,
    packets: 0,
    sent: /** @type {any[]} */ ([]),
    broken: false,
  };
  const channel = (/** @type {string} */ name) => ({
    name,
    send: async (/** @type {any} */ row) => {
      if (box.broken && name === 'email') throw new Error('mail AUTH was refused (535)');
      box.sent.push({ name, ...row });
    },
  });
  const clock = () => box.now;
  const owner = createOwner({
    password: PASSWORD,
    clock,
    people: PEOPLE,
    hourOf: (/** @type {number} */ ts) => new Date(ts).getUTCHours(),
    channels: [channel('phone'), channel('email')],
    ...opts.owner,
  });
  const nameOf = (/** @type {string} */ id) => (id === CAM ? 'Garage <camera>' : undefined);
  const learner = createLearner({ clock, onUnusual: owner.notify });
  const enforcer = createEnforcer({
    clock,
    nameOf,
    onNotify: owner.notify,
    onAudit: (/** @type {any} */ entry) => {
      learner.onAudit(entry);
      owner.record(entry);
    },
    ...opts.enforcer,
  });
  const fence = createFence({
    clock,
    nameOf,
    onNotify: owner.notify,
    onAudit: owner.record,
    newDevices: 'report',
    known: [CAM],
  });
  owner.attach(enforcer, { learner, fence, nameOf });
  await enforcer.start();
  await fence.start();
  const { port, close } = await owner.listen({ port: 0 });
  t.after(close);
  const login = async (/** @type {string} */ password) => {
    const answer = await ask(
      http,
      { port, method: 'POST', path: '/login' },
      `password=${encodeURIComponent(password)}`,
    );
    const cookie = String(answer.headers['set-cookie']).split(';')[0];
    const get = async (path = '/') => (await ask(http, { port, path, headers: { cookie } })).text;
    const csrf = (/name="csrf" value="([0-9a-f]+)"/.exec(await get()) || [])[1];
    const press = (/** @type {string} */ action, id = '', more = '') =>
      ask(
        http,
        { port, method: 'POST', path: `/${action}`, headers: { cookie } },
        `csrf=${csrf}&id=${encodeURIComponent(id)}${more}`,
      );
    return { get, press };
  };
  const attack = async (detector = 'horizontal-scan') => {
    enforcer.consider({ device: CAM, detector });
    await enforcer.settled();
  };
  return { box, owner, learner, enforcer, fence, port, login, attack };
}

test('each person sees and does only what their role allows', async (t) => {
  const { enforcer, login, attack } = await setup(t);
  await attack();
  const [{ id }] = enforcer.active();
  const viewer = await login('grandpa looks only');
  const seen = await viewer.get();
  assert.match(seen, /Cut Garage &lt;camera&gt; off/);
  assert.match(seen, /You can look, but not change anything/);
  assert.doesNotMatch(seen, /action="\/(undo|stop|test|repair)"/);
  const device = `/device?id=${encodeURIComponent(CAM)}`;
  assert.doesNotMatch(await viewer.get(device), /<form/);
  for (const action of ['undo', 'stop', 'test', 'repair', 'welcome']) {
    assert.strictEqual((await viewer.press(action, id)).status, 403);
  }
  assert.strictEqual(enforcer.active().length, 1);

  const helper = await login('kim has a password');
  const page = await helper.get();
  assert.match(page, /action="\/undo"/);
  assert.doesNotMatch(page, /action="\/(stop|repair|limit)"/);
  assert.strictEqual((await helper.press('stop')).status, 403);
  assert.strictEqual((await helper.press('undo', id)).status, 303);
  assert.strictEqual(enforcer.active().length, 0);
  assert.strictEqual(enforcer.audit().at(-1)?.by, 'kim', 'the log names the person');
});

test('people need a name, a role, and a password of their own', () => {
  const [kim] = PEOPLE;
  for (const people of [
    'kim',
    [{ ...kim, role: 'boss' }],
    [{ ...kim, password: 'short' }],
    [{ ...kim, password: PASSWORD }],
    [{ ...kim, name: 'owner' }],
    [{ ...kim, name: '' }],
    [null],
    Array.from({ length: 16 }, (_, i) => ({ ...kim, name: `n${i}`, password: `a password ${i}` })),
  ]) {
    assert.throws(
      () => createOwner(/** @type {any} */ ({ password: PASSWORD, people })),
      TypeError,
    );
  }
});

test('the test button says which alerts worked', async (t) => {
  const { box, owner, login } = await setup(t);
  const me = await login(PASSWORD);
  await me.press('test');
  assert.match(await me.get(), /Sent by phone, email\. Check that it arrived/);
  assert.deepStrictEqual(
    box.sent.map((row) => [row.name, row.kind]),
    [
      ['phone', 'test'],
      ['email', 'test'],
    ],
  );
  box.broken = true;
  await me.press('test');
  const page = await me.get();
  assert.match(page, /Sent by phone\. Check that it arrived\. Could not send by email/);
  assert.doesNotMatch(page, /535/);
  assert.match(owner.problems()[0].error, /535/);

  const none = await setup(t, { owner: { channels: [] } });
  const other = await none.login(PASSWORD);
  await other.press('test');
  assert.match(await other.get(), /No alert is set up/);
});

test('a device page shows its history, and what is normal for it', async (t) => {
  const { box, enforcer, learner, login, attack } = await setup(t);
  for (let day = 0; day < 8; day += 1) {
    learner.observe({
      type: 'dns',
      device: CAM,
      ts: box.now,
      qname: 'api.maker.example',
      answers: [{ value: '203.0.113.1' }],
    });
    learner.observe({
      type: 'flow',
      direction: 'out',
      device: CAM,
      ts: box.now,
      dstIp: '203.0.113.1',
      bytesOut: 2_500_000,
    });
    box.now += DAY;
  }
  await attack();
  const me = await login(PASSWORD);
  assert.match(
    await me.get(),
    /href="\/device\?id=aa%3Abb%3Acc%3Add%3Aee%3A01">Garage &lt;camera&gt;/,
  );
  const path = `/device?id=${encodeURIComponent(CAM)}`;
  let page = await me.get(path);
  assert.match(page, /Usual day: 2\.5 MB sent/);
  assert.match(page, /Usual places: api\.maker\.example/);
  assert.match(page, /Practice: Blocked, reason: horizontal-scan/);
  assert.match(page, /Cut Garage &lt;camera&gt; off.*Ends in 10 minutes/);
  await enforcer.undo(enforcer.active()[0].id, { by: 'kim' });
  page = await me.get(path);
  assert.match(page, /The block was undone, reason: horizontal-scan, by kim/);
  assert.match(page, /Not blocked and not limited/);
  assert.match(await me.get('/device?id=%3Cscript%3E'), /&lt;script&gt;.*Nothing happened yet/s);
});

test('nobody reads a device page without the password', async (t) => {
  const { port } = await setup(t);
  const answer = await ask(http, { port, path: `/device?id=${encodeURIComponent(CAM)}` });
  assert.strictEqual(answer.status, 303);
  assert.strictEqual(answer.text, '');
});

test('practice blocks are answered on the screen, and the report says when it is ready', async (t) => {
  const { box, enforcer, learner, login, attack } = await setup(t);
  for (let day = 0; day < 7; day += 1) {
    learner.observe({
      type: 'flow',
      direction: 'out',
      device: CAM,
      ts: box.now,
      dstIp: '203.0.113.1',
    });
    box.now += DAY;
  }
  await attack();
  await attack('packet-flood');
  const me = await login(PASSWORD);
  box.now += HOUR;
  enforcer.tick();
  let page = await me.get();
  assert.match(page, /Not yet\.<\/strong> In 7 days of practice, 1 block would have happened/);
  assert.match(page, /would have been blocked 1 hour ago|would have been blocked 60 minutes ago/);
  const id = learner.unanswered()[0].id;
  await me.press('deny', id);
  page = await me.get();
  assert.match(page, /will remember that this block was a mistake/);
  assert.match(page, /1 mistake could happen again/);
  await me.press('confirm', id);
  assert.match(await me.get(), /Ready\.<\/strong>.*real blocking looks safe to try/);
});

test('repair mode opens from the screen, with a clear answer to a bad name', async (t) => {
  const { enforcer, login, attack } = await setup(t);
  await attack();
  const [{ id }] = enforcer.active();
  const me = await login(PASSWORD);
  const path = `/device?id=${encodeURIComponent(CAM)}`;
  assert.ok((await me.get()).includes(`<a href="${path}">Repair this device</a>`));
  const form = await me.get(path);
  assert.match(form, /action="\/repair"/);
  assert.doesNotMatch(form, /http-equiv="refresh"/, 'a reload would wipe what you type');
  await me.press('repair', id, '&places=not+a+name');
  assert.match(await me.get(), /That is not a server name/);
  await me.press(
    'repair',
    id,
    `&places=${encodeURIComponent('update.maker.example, fw.maker.example')}`,
  );
  assert.deepStrictEqual(enforcer.active()[0].repair?.places, [
    'update.maker.example',
    'fw.maker.example',
  ]);
  assert.match(await me.get(path), /It may reach only update\.maker\.example, fw\.maker\.example/);
  assert.match(await me.get(), /Repair mode is open/);
  await me.press('endrepair', id);
  assert.strictEqual(enforcer.active()[0].repair, null);
});

test('the weekly summary counts, goes out once a week, and is on the screen', async (t) => {
  const { box, owner, fence, login, attack } = await setup(t);
  await attack();
  await attack('fan-out');
  fence.observe({ type: 'flow', direction: 'out', device: NEW, dstIp: '8.8.8.8' });
  owner.record({
    ts: box.now,
    event: 'applied',
    device: CAM,
    action: 'isolate-device',
    dryRun: false,
  });
  owner.record({ ts: box.now, event: 'block-expired', device: CAM, packets: 4210, dryRun: false });
  owner.record({ ts: box.now, event: 'repaired', device: null });
  const text = owner.summary();
  assert.match(
    text,
    /^Your last 7 days\. 1 attack was blocked\. 1 block would have happened in practice\. 1 device would have been slowed down in practice\./,
  );
  assert.match(text, /4,210 packets or more were stopped\. 1 new device joined\./);
  assert.match(text, /The firewall was repaired once\. 1 question waits for you\.$/);
  const me = await login(PASSWORD);
  assert.match(await me.get(), /1 attack was blocked/);

  box.sent.length = 0;
  owner.tick();
  box.now += 7 * DAY;
  owner.tick();
  owner.tick();
  await owner.settled();
  assert.deepStrictEqual(
    box.sent.map((row) => row.kind).filter((kind) => kind === 'summary'),
    ['summary', 'summary'],
    'one for each channel',
  );
  assert.match(owner.summary(), /Nothing happened/, 'an old week is not counted');
});

test('calm alerts wait for the morning, urgent ones do not', async (t) => {
  const { box, owner } = await setup(t, { owner: { quiet: { from: 22, to: 7 } } });
  const row = (/** @type {string} */ message, urgent = false) =>
    owner.notify({ ts: box.now, kind: 'ended', urgent, message });
  row('at midnight');
  row('attack!', true);
  await owner.settled();
  assert.deepStrictEqual([...new Set(box.sent.map((item) => item.message))], ['attack!']);
  assert.strictEqual(owner.notices().length, 2, 'the screen shows both at once');
  owner.tick();
  box.now += 7 * HOUR;
  owner.tick();
  await owner.settled();
  assert.strictEqual(
    box.sent.at(-1).message,
    '1 message waited during your quiet hours.\n- at midnight',
  );
  row('by day');
  await owner.settled();
  assert.strictEqual(box.sent.at(-1).message, 'by day');
  box.now += 15 * HOUR;
  for (let i = 0; i < 120; i += 1) row(`m${i}`);
  assert.strictEqual(owner.checkpoint().later.length, 100);
  for (const quiet of [null, {}, { from: 1, to: 1 }, { from: -1, to: 3 }, { from: 1, to: 24 }]) {
    assert.throws(() => createOwner(/** @type {any} */ ({ password: PASSWORD, quiet })), TypeError);
  }
});

test('history survives a restart, stays bounded, and a bad file is refused whole', () => {
  let now = 100 * DAY;
  const make = () => createOwner({ password: PASSWORD, clock: () => now });
  const owner = make();
  const say = (/** @type {any} */ more) =>
    owner.record({ ts: now, event: 'applied', device: CAM, detector: 'horizontal-scan', ...more });
  for (let i = 0; i < 600; i += 1) say({ device: `d${i}` });
  for (let i = 0; i < 300; i += 1) {
    now += 2 * HOUR;
    say({});
  }
  for (let i = 0; i < 50; i += 1) say({ event: 'outside', address: `203.0.113.${i}` });
  for (const row of [null, {}, { event: 'applied' }, { ts: 1, event: 'constructor', device: CAM }])
    owner.record(/** @type {any} */ (row));
  say({ device: '__proto__' });
  owner.notify({ ts: now, kind: 'blocked', urgent: true, message: 'x' });
  const saved = JSON.parse(JSON.stringify(owner.checkpoint()));
  assert.strictEqual(saved.history.devices.length, 512);
  const [, rows] = saved.history.devices.at(-1);
  assert.strictEqual(rows.length, 200);
  assert.strictEqual(rows.at(-1).count, 50, 'a repeated event is one row');
  for (let i = 0; i < 40; i += 1) {
    now += DAY;
    say({});
  }
  assert.ok(owner.checkpoint().history.days.length <= 35);

  const next = make();
  next.restore(saved);
  assert.deepStrictEqual(next.checkpoint(), saved);
  const change = (/** @type {(data: any) => void} */ work) => {
    const data = structuredClone(saved);
    work(data);
    assert.throws(() => next.restore(data), TypeError);
  };
  change((data) => (data.v = 2));
  change((data) => (data.notices = 'x'));
  change((data) => (data.later = [{ ts: 1 }]));
  change((data) => (data.summaryTs = null));
  change((data) => (data.history = null));
  change((data) => (data.history.devices[0][0] = '__proto__'));
  change((data) => (data.history.devices[0][1][0].event = 'nope'));
  change((data) => (data.history.devices[0][1][0].count = 0));
  change((data) => (data.history.devices[0][1][0].by = 5));
  change((data) => (data.history.days[0][1] = { constructor: 1 }));
  change((data) => (data.history.days[0][1].blocked = -1));
  assert.throws(() => next.restore(/** @type {any} */ (null)), TypeError);
  assert.deepStrictEqual(next.checkpoint(), saved);
});

test('the connection can be encrypted with a certificate made here', async (t) => {
  const hosts = ['localhost', '192.168.1.1', '127.0.0.1', 'fd00::1'];
  const made = createCertificate({ hosts });
  const cert = new X509Certificate(made.cert);
  assert.strictEqual(cert.verify(cert.publicKey), true);
  assert.strictEqual(cert.checkPrivateKey(createPrivateKey(made.key)), true);
  assert.strictEqual(cert.checkHost('localhost'), 'localhost');
  assert.strictEqual(cert.checkIP('192.168.1.1'), '192.168.1.1');
  assert.strictEqual(cert.checkIP('fd00::1'), 'fd00::1');
  assert.strictEqual(cert.checkHost('evil.example'), undefined);
  assert.strictEqual(cert.fingerprint256, made.fingerprint);
  assert.strictEqual(cert.ca, false);

  const owner = createOwner({ password: PASSWORD });
  const server = await owner.listen({ port: 0, tls: made });
  t.after(server.close);
  const { port } = server;
  // The client trusts only this certificate, and checks the name in it.
  const options = { port, ca: made.cert, method: 'POST', path: '/login' };
  const answer = await ask(https, options, `password=${encodeURIComponent(PASSWORD)}`);
  assert.strictEqual(answer.status, 303);
  assert.match(
    String(answer.headers['set-cookie']),
    /; Secure; Path=\/; HttpOnly; SameSite=Strict/,
  );
  await assert.rejects(ask(https, { port, path: '/' }), /self-signed/);
  await assert.rejects(ask(http, { port, path: '/' }));
});

test('certificate dates and odd input', () => {
  const at = (/** @type {number} */ year) => Date.UTC(year, 0, 2, 3, 4, 5, 678);
  const old = createCertificate({ hosts: ['hubvik.home'], days: 10, clock: () => at(2027) });
  const cert = new X509Certificate(old.cert);
  assert.strictEqual(Date.parse(cert.validFrom), Date.UTC(2027, 0, 1, 3, 4, 5));
  assert.strictEqual(Date.parse(cert.validTo), old.expiresTs);
  const late = createCertificate({ hosts: ['a'], clock: () => at(2050) });
  assert.strictEqual(Date.parse(new X509Certificate(late.cert).validTo), late.expiresTs);
  for (const opts of [
    undefined,
    {},
    { hosts: [] },
    { hosts: ['a b'] },
    { hosts: ['fe80::1%en0'] },
    { hosts: [5] },
    { hosts: ['a'], days: 398 },
    { hosts: ['a'], days: 0 },
  ]) {
    assert.throws(() => createCertificate(/** @type {any} */ (opts)), TypeError);
  }
});

test('a new device is listed as waiting for you, until you answer', async (t) => {
  const { box, fence, login } = await setup(t);
  const me = await login(PASSWORD);
  assert.match(await me.get(), /Nothing is waiting/);
  const guest = 'aa:bb:cc:dd:ee:99';
  fence.observe({ type: 'flow', device: guest, ts: box.now, dstIp: '8.8.4.4', direction: 'out' });
  await fence.settled();
  let page = await me.get();
  assert.doesNotMatch(page, /Nothing is waiting/);
  assert.match(page, /is yours\. <a href="#waiting">Answer below/);
  assert.match(page, new RegExp(`Waiting for you</h2>.*New device: ${guest}`, 's'));
  await me.press('refuse', guest);
  page = await me.get();
  assert.match(page, new RegExp(`Nothing is waiting.*Devices you refused</h2>.*${guest}`, 's'));
});

test('the screen says what to do first, what was contacted, and how to fix it', async (t) => {
  const { box, enforcer, login, attack } = await setup(t);
  const me = await login(PASSWORD);
  assert.match(await me.get(), /Do this first<\/h2><p>Nothing needs you now/);
  const laptop = 'aa:bb:cc:dd:ee:22';
  const flow = { type: 'flow', direction: 'lan', ts: box.now, dstPort: 80 };
  enforcer.observe({ ...flow, device: laptop, srcIp: '192.168.1.20', dstIp: '8.8.4.4' });
  enforcer.observe({ ...flow, device: CAM, srcIp: '192.168.1.10', dstIp: '192.168.1.20' });
  await attack();
  await attack('fan-out');
  const page = await me.get();
  assert.match(page, /Do this first<\/h2><ol><li>Look at Garage &lt;camera&gt;\./);
  assert.match(page, new RegExp(`it contacted <a href="[^"]+">${laptop}</a>`));
  assert.match(page, /What to do<\/a>/);
  assert.match(page, /<summary>1 more about Garage &lt;camera&gt;/);
  assert.doesNotMatch(page, /<camera>/);
  const device = await me.get(`/device?id=${encodeURIComponent(CAM)}`);
  assert.match(device, /What to do<\/h2><ol><li>Unplug it/);
  assert.doesNotMatch(device, /all is well/, 'the attack decides, not the slowing');
  assert.match(device, new RegExp(laptop));
});

test('one device that asks first can get automatic blocking back', async (t) => {
  const { enforcer, login } = await setup(t);
  enforcer.askFirst('horizontal-scan', { by: 'learner', device: CAM });
  const me = await login(PASSWORD);
  assert.match(await me.get(), /wrong too often for Garage &lt;camera&gt;/);
  await me.press('trust', `horizontal-scan|${CAM}`);
  assert.deepStrictEqual(enforcer.status().askFirstFor, []);
});

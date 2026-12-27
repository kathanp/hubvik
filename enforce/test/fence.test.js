'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createFence } = require('../src/index.js');

const CAM = 'aa:bb:cc:dd:ee:01';
const PLUG = 'aa:bb:cc:dd:ee:02';
const GATEWAY = 'aa:bb:cc:dd:ee:fe';
const HOUR = 3_600_000;
const by = 'sam';

/** @param {string} code */
const coded = (code) => (/** @type {any} */ err) => err.code === code;

/**
 * @param {any} [opts]
 */
async function setup(opts = {}) {
  const box = {
    now: 1_000_000,
    fail: false,
    scripts: /** @type {string[]} */ ([]),
    notices: /** @type {any[]} */ ([]),
  };
  const fence = createFence({
    dryRun: false,
    clock: () => box.now,
    run: async (/** @type {string} */ script) => {
      if (box.fail) throw new Error('nft');
      box.scripts.push(script);
    },
    onNotify: (/** @type {any} */ row) => void box.notices.push(row),
    protect: { macs: [GATEWAY], devices: ['lock'] },
    ...opts,
  });
  await fence.start();
  box.scripts.length = 0;
  const last = () => box.scripts.at(-1) || '';
  const dns = async (/** @type {string} */ qname, /** @type {string[]} */ ...ips) => {
    const answers = ips.map((value) => ({ type: 'A', value }));
    fence.observe({ type: 'dns', device: CAM, ts: box.now, qname, answers });
    await fence.settled();
  };
  const flow = (/** @type {string} */ dstIp, device = CAM) =>
    fence.observe({ type: 'flow', direction: 'out', device, ts: box.now, dstIp });
  return { box, fence, last, dns, flow };
}

test('a limited device reaches only its places, by name, address, and range', async () => {
  const { fence, last, dns } = await setup();
  await fence.allowOnly(CAM, ['api.maker.example', '*.cdn.example', '203.0.113.0/24'], { by });
  assert.match(last(), /fenced \{ aa:bb:cc:dd:ee:01 timeout 3600s \}/);
  assert.match(last(), /allow4 \{ aa:bb:cc:dd:ee:01 \. 203\.0\.113\.0\/24 timeout 3720s \}/);
  await dns('API.maker.example.', '198.51.100.1');
  await dns('a.b.cdn.example', '198.51.100.2', '2001:db8::1');
  assert.match(last(), /198\.51\.100\.1 timeout/);
  assert.match(last(), /198\.51\.100\.2 timeout/);
  assert.match(last(), /allow6 \{ aa:bb:cc:dd:ee:01 \. 2001:db8::1 /);
  await dns('maker.example', '198.51.100.3');
  await dns('evil-cdn.example', '198.51.100.4');
  await dns('api.maker.example.evil.example', '198.51.100.5');
  assert.doesNotMatch(last(), /198\.51\.100\.[345]/);
});

test('a DNS answer never opens a private or special address', async () => {
  const { box, fence, dns } = await setup();
  await fence.allowOnly(CAM, ['api.maker.example'], { by });
  const count = box.scripts.length;
  await dns(
    'api.maker.example',
    '192.168.1.1',
    '10.0.0.1',
    '127.0.0.1',
    '169.254.169.254',
    'fd00::1',
    '::ffff:192.168.1.1',
    'x } ; flush ruleset',
  );
  assert.strictEqual(box.scripts.length, count);
});

test('ranges inside each other are joined, because the kernel refuses overlaps', async () => {
  const { fence, last, dns } = await setup();
  const list = ['203.0.113.7', '203.0.113.0/24', '203.0.0.0/16', 'a.example', '203.0.113.7'];
  await fence.allowOnly(CAM, list, { by });
  await dns('a.example', '203.0.113.9');
  assert.match(last(), /allow4 \{ aa:bb:cc:dd:ee:01 \. 203\.0\.0\.0\/16 timeout 3720s \}/);
});

test('the owner hears once a day about a place that is not on the list', async () => {
  const { box, fence, flow } = await setup({ nameOf: () => 'Camera' });
  await fence.allowOnly(CAM, ['203.0.113.0/24'], { by });
  flow('203.0.113.5');
  flow('192.0.2.9', PLUG);
  assert.strictEqual(box.notices.length, 0);
  flow('198.51.100.1');
  flow('198.51.100.2');
  assert.strictEqual(box.notices.length, 1);
  assert.match(box.notices[0].message, /^Camera tried to reach 198\.51\.100\.1, .* It was stopped/);
  box.now += 24 * HOUR;
  fence.tick();
  flow('198.51.100.2');
  assert.strictEqual(box.notices.length, 2);
});

test('rules are renewed before they run out, and old addresses are dropped', async () => {
  const { box, fence, last, dns } = await setup();
  await fence.allowOnly(CAM, ['a.example'], { by });
  await dns('a.example', '198.51.100.1');
  const count = box.scripts.length;
  fence.tick();
  await fence.settled();
  assert.strictEqual(box.scripts.length, count, 'nothing to do yet');
  box.now += HOUR / 2;
  fence.tick();
  await fence.settled();
  assert.strictEqual(box.scripts.length, count + 1);
  assert.match(last(), /198\.51\.100\.1/);
  box.now += 24 * HOUR;
  fence.tick();
  await fence.settled();
  assert.doesNotMatch(last(), /198\.51\.100\.1/);
  await fence.allowAll(CAM, { by });
  assert.doesNotMatch(last(), /add element/);
});

test('a new device waits for the owner', async () => {
  const { box, fence, last, flow } = await setup({ newDevices: 'hold', known: [CAM] });
  flow('203.0.113.1');
  flow('203.0.113.1', GATEWAY);
  flow('203.0.113.1', 'lock');
  assert.strictEqual(box.notices.length, 0);
  flow('203.0.113.1', PLUG);
  flow('203.0.113.1', PLUG);
  await fence.settled();
  assert.strictEqual(box.notices.length, 1);
  assert.match(box.notices[0].message, /has no internet until you say it is yours/);
  assert.match(last(), /held \{ aa:bb:cc:dd:ee:02 /);
  await fence.refuse(PLUG, { by });
  assert.match(last(), /held \{ aa:bb:cc:dd:ee:02 /);
  await fence.welcome(PLUG, { by });
  assert.doesNotMatch(last(), /add element/);
  flow('203.0.113.1', PLUG);
  assert.deepStrictEqual(fence.waiting(), []);
});

test('report asks but holds only a device the owner refused', async () => {
  const { box, fence, last, flow } = await setup({ newDevices: 'report', known: [] });
  flow('203.0.113.1', PLUG);
  await fence.settled();
  assert.match(box.notices[0].message, /Is it yours\?/);
  assert.strictEqual(box.scripts.length, 0);
  await fence.refuse(PLUG, { by });
  assert.match(last(), /held \{ aa:bb:cc:dd:ee:02 /);
});

test('a flood of new devices holds a limited number and tells the owner once', async () => {
  const { box, fence, flow } = await setup({ newDevices: 'hold', known: [], maxWaiting: 3 });
  for (let i = 10; i < 60; i += 1) flow('203.0.113.1', `aa:bb:cc:dd:ee:${i}`);
  await fence.settled();
  assert.strictEqual(fence.waiting().length, 3);
  assert.strictEqual(box.notices.length, 4);
  assert.match(box.notices[3].message, /Too many new devices/);
  assert.strictEqual(box.scripts.length, 1, 'changes that arrive together are one script');
});

test('practice is the default, tells the same story, and never calls run', async () => {
  let calls = 0;
  const { box, fence, flow } = await setup({
    dryRun: undefined,
    run: () => (calls += 1),
    newDevices: 'hold',
    known: [CAM],
  });
  const { script } = await fence.allowOnly(CAM, ['203.0.113.1'], { by });
  assert.match(script, /fenced/);
  flow('198.51.100.1');
  flow('198.51.100.1', PLUG);
  await fence.stop({ by });
  assert.strictEqual(calls, 0);
  for (const row of box.notices) assert.match(row.message, /^Practice, nothing was changed/);
});

test('a failed command is reported once and tried again by tick', async () => {
  const { box, fence } = await setup();
  box.fail = true;
  await assert.rejects(fence.allowOnly(CAM, ['203.0.113.1'], { by }), coded('RUN_FAILED'));
  fence.tick();
  await fence.settled();
  assert.strictEqual(box.notices.length, 1);
  assert.strictEqual(box.notices[0].kind, 'fence-failed');
  assert.strictEqual(fence.status().working, false);
  box.fail = false;
  fence.tick();
  await fence.settled();
  assert.strictEqual(fence.status().working, true);
});

test('stop removes the table and later changes wait for start', async () => {
  const { box, fence, last } = await setup();
  await fence.allowOnly(CAM, ['203.0.113.1'], { by });
  await fence.stop({ by });
  assert.strictEqual(last(), 'add table inet hubvik_fence\ndelete table inet hubvik_fence\n');
  const count = box.scripts.length;
  await fence.allowOnly(PLUG, ['203.0.113.1'], { by });
  fence.tick();
  await fence.settled();
  assert.strictEqual(box.scripts.length, count);
  await fence.start();
  assert.match(last(), /fenced \{ aa:bb:cc:dd:ee:01 .*, aa:bb:cc:dd:ee:02 /);
});

test('bad places, protected devices, and caps are refused', async () => {
  const { fence } = await setup({
    maxFenced: 1,
    macOf: (/** @type {string} */ id) => (id === 'twin' ? CAM : id),
  });
  for (const places of [
    [],
    'x',
    [5],
    ['bare'],
    ['a b.example'],
    ['0.0.0.0/0'],
    ['::/0'],
    ['1.2.3.4/40'],
    ['999.1.1.1'],
    ['*'],
    ['x } ; flush ruleset'],
    Array.from({ length: 129 }, (_, i) => `h${i}.example`),
  ]) {
    await assert.rejects(fence.allowOnly(CAM, /** @type {any} */ (places), { by }), (err) => {
      return coded('PLACE_IS_INVALID')(err);
    });
  }
  const ok = ['203.0.113.1'];
  await assert.rejects(fence.allowOnly('lock', ok, { by }), coded('MAC_IS_UNKNOWN'));
  await assert.rejects(fence.allowOnly(GATEWAY, ok, { by }), coded('DEVICE_IS_PROTECTED'));
  await assert.rejects(fence.allowOnly('__proto__', ok, { by }), coded('DEVICE_NOT_FOUND'));
  await assert.rejects(fence.allowOnly(CAM, ok, /** @type {any} */ ({})), coded('BY_IS_REQUIRED'));
  await fence.allowOnly(CAM, ok, { by });
  await assert.rejects(fence.allowOnly('twin', ok, { by }), coded('MAC_IS_SHARED'));
  await assert.rejects(fence.allowOnly(PLUG, ok, { by }), coded('TOO_MANY_FENCED'));
  for (const call of [fence.allowAll, fence.welcome, fence.refuse]) {
    await assert.rejects(call.call(fence, PLUG, { by }), coded('DEVICE_NOT_FOUND'));
  }
});

test('addresses stay bounded', async () => {
  const { fence, dns } = await setup({ maxAddresses: 5, auditCap: 10 });
  await fence.allowOnly(CAM, ['a.example'], { by });
  for (let i = 1; i < 40; i += 1) await dns('a.example', `198.51.100.${i}`);
  assert.strictEqual(fence.checkpoint().fenced[0][5].length, 5);
  assert.ok(fence.audit().length <= 10);
});

test('a checkpoint puts the limits back, and a bad one is refused whole', async () => {
  const first = await setup({ newDevices: 'hold', known: [CAM] });
  await first.fence.allowOnly(CAM, ['a.example', '203.0.113.0/24'], { by });
  await first.dns('a.example', '198.51.100.1');
  first.flow('203.0.113.1', PLUG);
  await first.fence.refuse(PLUG, { by });
  const saved = JSON.parse(JSON.stringify(first.fence.checkpoint()));
  const fresh = async (more = {}) => {
    const made = await setup({ newDevices: 'hold', known: [], ...more });
    await made.fence.stop({ by });
    return made;
  };
  const second = await fresh();
  second.fence.restore(saved);
  await second.fence.start();
  assert.match(second.last(), /198\.51\.100\.1/);
  assert.match(second.last(), /held \{ aa:bb:cc:dd:ee:02/);
  assert.throws(() => second.fence.restore(saved), coded('RESTORE_AFTER_START'));

  const practice = await fresh({ dryRun: true });
  practice.fence.restore(saved);
  assert.deepStrictEqual(practice.fence.fenced(), []);

  const [row] = saved.fenced;
  const change = (/** @type {number} */ i, /** @type {any} */ value) => ({
    ...saved,
    fenced: [row.with(i, value)],
  });
  for (const data of [
    null,
    { ...saved, v: 2 },
    { ...saved, known: ['__proto__'] },
    { ...saved, waiting: [[PLUG, 1, 'yes']] },
    { ...saved, fenced: [row, row] },
    change(1, GATEWAY),
    change(1, 'x'),
    change(2, ['0.0.0.0/0']),
    change(3, ''),
    change(5, [['192.168.1.1', 1]]),
    change(5, [['198.51.100.1', 1e15]]),
  ]) {
    const { fence } = await fresh();
    assert.throws(() => fence.restore(data), coded('CHECKPOINT_IS_INVALID'));
    assert.deepStrictEqual(fence.fenced(), []);
  }
});

test('bad options and odd events are refused', async () => {
  for (const opts of [
    null,
    { dryRun: 'no' },
    { dryRun: false },
    { dryRun: false, run() {} },
    { newDevices: 'maybe' },
    { newDevices: 'hold' },
    { leaseMs: 1000 },
    { maxFenced: 0 },
  ]) {
    assert.throws(() => createFence(opts), coded('OPTIONS_ARE_INVALID'));
  }
  const { box, fence } = await setup({ newDevices: 'hold', known: [] });
  for (const event of [null, 5, {}, { device: '' }, { device: '__proto__' }]) fence.observe(event);
  assert.strictEqual(box.notices.length, 0);
});

test('a broken notifier or audit hook does not stop the fence', async () => {
  const boom = () => {
    throw new Error('x');
  };
  const { fence, flow } = await setup({
    newDevices: 'hold',
    known: [],
    onNotify: boom,
    onAudit: boom,
  });
  flow('203.0.113.1', PLUG);
  await fence.settled();
  assert.strictEqual(fence.waiting().length, 1);
  assert.ok(fence.audit().some((/** @type {any} */ row) => row.event === 'notify-failed'));
});

'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createGroups, createFence } = require('../src/index.js');
const { createKernel } = require('./kernel.js');

const CAM = 'aa:bb:cc:dd:ee:01';
const LAPTOP = 'aa:bb:cc:dd:ee:02';
const PRINTER = 'aa:bb:cc:dd:ee:03';
const NEW = 'aa:bb:cc:dd:ee:77';
const GATEWAY = 'aa:bb:cc:dd:ee:fe';
const ROUTED = 'inet hubvik_groups';
const BRIDGE = 'bridge hubvik_groups';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const by = 'sam';
const GROUPS = {
  cameras: { devices: [CAM], notTo: ['laptops'] },
  laptops: { devices: [LAPTOP] },
};

/** @param {string} code */
const coded = (code) => (/** @type {any} */ err) => err.code === code;

/**
 * @param {any} [opts]
 */
async function setup(opts = {}) {
  const kernel = createKernel();
  const box = { now: 1_000_000, notices: /** @type {any[]} */ ([]) };
  const groups = createGroups({
    dryRun: false,
    groups: GROUPS,
    sameNetwork: true,
    run: kernel.run,
    read: kernel.read,
    clock: () => box.now,
    onNotify: (/** @type {any} */ row) => void box.notices.push(row),
    protect: { macs: [GATEWAY], devices: ['lock'], addresses: ['192.168.1.53'] },
    macOf: (/** @type {string} */ id) => (id === 'lock' ? 'aa:bb:cc:dd:ee:10' : id),
    ...opts,
  });
  await groups.start();
  const flow = async (
    /** @type {string} */ device,
    /** @type {string} */ srcIp,
    dstIp = '8.8.8.8',
  ) => {
    groups.observe({ type: 'flow', direction: 'lan', device, srcIp, dstIp });
    await groups.settled();
  };
  return { kernel, box, groups, flow };
}

test('cameras cannot reach laptops, from the first moment and by learned address', async () => {
  const { kernel, box, groups, flow } = await setup();
  assert.deepStrictEqual(kernel.keys(BRIDGE, 'apart'), [`${CAM} . ${LAPTOP}`]);
  assert.deepStrictEqual(kernel.keys(ROUTED, 'apart4'), []);
  await flow(LAPTOP, '192.168.1.20');
  await flow(LAPTOP, 'fd00::20');
  await flow(LAPTOP, '203.0.113.9');
  await flow(LAPTOP, '192.168.1.53');
  assert.deepStrictEqual(kernel.keys(ROUTED, 'apart4'), [`${CAM} . 192.168.1.20`]);
  assert.deepStrictEqual(kernel.keys(ROUTED, 'apart6'), [`${CAM} . fd00::20`]);

  await flow(CAM, '192.168.1.30', '192.168.1.20');
  await flow(CAM, '192.168.1.30', '192.168.1.20');
  assert.strictEqual(box.notices.length, 1);
  assert.match(box.notices[0].message, /tried to reach .*:02, which its group may not do/);
  await flow(LAPTOP, '192.168.1.20', '192.168.1.30');
  assert.strictEqual(box.notices.length, 1, 'the laptop may reach the camera');

  await flow(PRINTER, '192.168.1.20');
  assert.deepStrictEqual(kernel.keys(ROUTED, 'apart4'), [], 'the address moved to a free device');
  assert.deepStrictEqual(await groups.verify(), { checked: true, ok: true, repaired: false });
  kernel.tables.delete(BRIDGE);
  assert.strictEqual((await groups.verify()).repaired, true);
  assert.deepStrictEqual(kernel.keys(BRIDGE, 'apart'), [`${CAM} . ${LAPTOP}`]);
});

test('groups change, run out, renew, and stop', async () => {
  const { kernel, box, groups, flow } = await setup();
  await flow(LAPTOP, '192.168.1.20');
  await groups.setGroup('printers', { devices: [PRINTER] }, { by });
  await groups.setGroup('cameras', { devices: [CAM], notTo: ['laptops', 'printers'] }, { by });
  assert.strictEqual(kernel.keys(BRIDGE, 'apart').length, 2);
  assert.deepStrictEqual(groups.groups().cameras, {
    devices: [CAM],
    notTo: ['laptops', 'printers'],
  });
  await assert.rejects(groups.removeGroup('printers', { by }), coded('GROUP_IS_INVALID'));
  await assert.rejects(groups.removeGroup('nope', { by }), coded('GROUP_NOT_FOUND'));
  assert.strictEqual(Object.keys(groups.groups()).length, 3, 'a refused change changes nothing');
  await groups.removeGroup('cameras', { by });
  assert.deepStrictEqual(kernel.keys(BRIDGE, 'apart'), []);
  await groups.setGroup('cameras', GROUPS.cameras, { by });
  box.now += 25 * HOUR;
  groups.tick();
  await groups.settled();
  assert.deepStrictEqual(kernel.keys(ROUTED, 'apart4'), [], 'an old address is forgotten');
  assert.strictEqual(groups.status().working, true);
  await groups.stop({ by });
  assert.strictEqual(kernel.tables.size, 0);
  assert.ok(groups.audit().some((row) => row.event === 'group-set' && row.by === by));
});

test('practice is the default and says so', async () => {
  const { kernel, box, groups, flow } = await setup({ dryRun: undefined, sameNetwork: undefined });
  await flow(LAPTOP, '192.168.1.20');
  await flow(CAM, '192.168.1.30', '192.168.1.20');
  assert.match(box.notices[0].message, /^Practice, nothing was changed/);
  assert.strictEqual(kernel.tables.size, 0);
  assert.strictEqual(groups.status().dryRun, true);
});

test('bad groups are refused, and the gateway can never be in one', async () => {
  const wrong = (/** @type {any} */ groups, more = {}) =>
    assert.throws(
      () => createGroups({ groups, protect: { macs: [GATEWAY], devices: [CAM] }, ...more }),
      coded('GROUP_IS_INVALID'),
    );
  wrong({ a: { devices: [GATEWAY] } });
  wrong({ a: { devices: [CAM], notTo: ['a'] } });
  wrong({ a: { devices: ['no-mac'] } });
  wrong({ a: { devices: [PRINTER], notTo: ['b'] } });
  wrong({ a: { devices: [PRINTER], notTo: 'b' } });
  wrong({ a: {} });
  wrong({ a: null });
  wrong({ 'a<b': { devices: [] } });
  wrong({ constructor: { devices: [] } });
  wrong({ a: { devices: [] }, b: { devices: [] } }, { maxGroups: 1 });
  wrong({ a: { devices: [PRINTER, LAPTOP] } }, { maxDevices: 1 });
  wrong({ a: { devices: [PRINTER, LAPTOP, NEW], notTo: ['a'] } }, { maxPairs: 5 });
  for (const groups of [[], 'x', null]) {
    assert.throws(() => createGroups({ groups }), coded('OPTIONS_ARE_INVALID'));
  }
  assert.throws(() => createGroups({ sameNetwork: 1 }), coded('OPTIONS_ARE_INVALID'));
  const { groups } = await setup();
  for (const event of [null, {}, { type: 'dns' }, { type: 'flow', device: '__proto__' }]) {
    groups.observe(event);
  }
  groups.observe({ type: 'flow', device: CAM, direction: 'in' });
  groups.observe({ type: 'flow', device: CAM, direction: 'out', srcIp: 'x', dstIp: 'y' });
});

test('learned addresses stay bounded', async () => {
  const { kernel, groups } = await setup();
  for (let i = 0; i < 1100; i += 1) {
    const srcIp = `10.0.${i >> 8}.${i & 255}`;
    groups.observe({ type: 'flow', direction: 'out', device: LAPTOP, srcIp, dstIp: '8.8.8.8' });
  }
  await groups.settled();
  assert.strictEqual(kernel.keys(ROUTED, 'apart4').length, 1024);
});

/**
 * A fence that knows a camera, which was blocked after 20 minutes.
 * @param {any} [opts]
 */
async function disguised(opts = {}) {
  const kernel = createKernel();
  const box = {
    now: 1_000_000,
    notices: /** @type {any[]} */ ([]),
    blocked: /** @type {any[]} */ ([]),
  };
  const fence = createFence({
    dryRun: false,
    run: kernel.run,
    clock: () => box.now,
    blocked: () => box.blocked,
    onNotify: (/** @type {any} */ row) => void box.notices.push(row),
    nameOf: (/** @type {string} */ id) => (id === CAM ? 'Garage camera' : id),
    protect: { macs: [GATEWAY] },
    ...opts,
  });
  await fence.start();
  const see = async (/** @type {string} */ device, /** @type {any} */ more) => {
    fence.observe({ device, ts: box.now, ...more });
    await fence.settled();
  };
  const dhcp = (/** @type {string} */ device, fingerprint = '1,3,6,15') =>
    see(device, { type: 'dhcp', mac: device, msg: 'request', fingerprint });
  const ask = (/** @type {string} */ device, /** @type {string} */ qname) =>
    see(device, { type: 'dns', qname, answers: [] });
  const block = () => {
    box.now += 20 * MINUTE;
    box.blocked = [
      { device: CAM, action: 'isolate-device', status: 'active', approvedTs: box.now },
    ];
    box.now += MINUTE;
  };
  const held = () => kernel.keys('inet hubvik_fence', 'held');
  return { kernel, box, fence, see, dhcp, ask, block, held };
}

test('a blocked device that comes back with a new address is held, and the owner is asked', async () => {
  const { box, fence, dhcp, block, held } = await disguised();
  await dhcp(CAM);
  block();
  await dhcp(NEW);
  assert.deepStrictEqual(held(), [NEW]);
  assert.strictEqual(fence.waiting()[0].like, CAM);
  assert.match(box.notices[0].message, /looks like Garage camera, which is blocked/);
  const next = createFence({
    dryRun: false,
    run() {},
    clock: () => box.now,
    protect: { macs: [GATEWAY] },
  });
  next.restore(fence.checkpoint());
  assert.strictEqual(next.waiting()[0].held, true, 'a restart keeps it held');
  await fence.welcome(NEW, { by });
  assert.deepStrictEqual(held(), []);
  await dhcp(NEW);
  assert.deepStrictEqual(held(), [], 'the answer is remembered');
});

test('the names it looks up give a device away too', async () => {
  const { ask, block, held } = await disguised({ newDevices: 'report', known: [CAM] });
  await ask(CAM, 'api.maker.example');
  await ask(CAM, 'p2p.maker.example');
  await ask(CAM, 'pool.ntp.example');
  await ask(LAPTOP, 'pool.ntp.example');
  block();
  await ask(NEW, 'pool.ntp.example');
  await ask(NEW, 'api.maker.example');
  assert.deepStrictEqual(held(), [], 'one name of its own is not enough');
  await ask(NEW, 'P2P.maker.example');
  assert.deepStrictEqual(held(), [NEW]);
});

test('an ordinary new device is not taken for the blocked one', async () => {
  const cases = /** @type {[string, (box: any) => Promise<void>][]} */ ([
    [
      'a twin with the same fingerprint exists',
      async ({ dhcp, block }) => {
        await dhcp(CAM);
        await dhcp(PRINTER);
        block();
        await dhcp(NEW);
      },
    ],
    [
      'the blocked device still talks',
      async ({ dhcp, block, box }) => {
        await dhcp(CAM);
        block();
        await dhcp(NEW, 'other');
        box.now += 1000;
        await dhcp(CAM);
        await dhcp(NEW);
      },
    ],
    [
      'it was there before the block',
      async ({ dhcp, block, ask }) => {
        await dhcp(CAM);
        await ask(NEW, 'x.example');
        block();
        await dhcp(NEW);
      },
    ],
    [
      'hubvik has only just started',
      async ({ dhcp, box }) => {
        await dhcp(CAM);
        box.blocked = [
          { device: CAM, action: 'isolate-device', status: 'active', approvedTs: box.now },
        ];
        box.now += 1000;
        await dhcp(NEW);
      },
    ],
    [
      'only one address is blocked, not the device',
      async ({ dhcp, block, box }) => {
        await dhcp(CAM);
        block();
        box.blocked[0].action = 'block-destination';
        await dhcp(NEW);
      },
    ],
    [
      'a different device',
      async ({ dhcp, block }) => {
        await dhcp(CAM);
        block();
        await dhcp(NEW, '1,2,3');
      },
    ],
  ]);
  for (const [name, work] of cases) {
    const box = await disguised();
    await work(box);
    assert.deepStrictEqual(box.held(), [], name);
  }
});

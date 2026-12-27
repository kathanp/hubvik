'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createEnforcer } = require('../src/index.js');
const { Contacts } = require('../src/contacts.js');

const CAM = 'aa:bb:cc:dd:ee:01';
const LAPTOP = 'aa:bb:cc:dd:ee:02';
const NAS = 'aa:bb:cc:dd:ee:03';
const GATEWAY = 'aa:bb:cc:dd:ee:fe';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const by = 'sam';
/** @type {Record<string, string>} */
const NAMES = { [CAM]: 'Garage camera', [LAPTOP]: 'Laptop', [NAS]: 'Storage' };
/** @type {Record<string, string>} */
const HOME = {
  [CAM]: '192.168.1.10',
  [LAPTOP]: '192.168.1.20',
  [NAS]: '192.168.1.30',
  [GATEWAY]: '192.168.1.1',
};

/**
 * @param {any} [opts]
 */
async function setup(opts = {}) {
  const box = {
    now: 1_000_000,
    scripts: /** @type {string[]} */ ([]),
    notices: /** @type {any[]} */ ([]),
  };
  const options = {
    dryRun: false,
    clock: () => box.now,
    run: async (/** @type {string} */ script) => void box.scripts.push(script),
    onNotify: (/** @type {any} */ row) => void box.notices.push(row),
    nameOf: (/** @type {string} */ id) => NAMES[id],
    protect: { macs: [GATEWAY] },
    ...opts,
  };
  const enforcer = createEnforcer(options);
  await enforcer.start();
  const see = async (detector = 'horizontal-scan', device = CAM) => {
    enforcer.consider({ device, detector, data: { dstIp: '203.0.113.5' } });
    await enforcer.settled();
  };
  const talk = (/** @type {string} */ from, /** @type {string} */ to, dstPort = 80) =>
    enforcer.observe({
      type: 'flow',
      direction: 'lan',
      device: from,
      srcIp: HOME[from],
      dstIp: HOME[to] || to,
      dstPort,
    });
  const wait = async (/** @type {number} */ ms) => {
    box.now += ms;
    enforcer.tick();
    await enforcer.settled();
  };
  return { box, enforcer, options, see, talk, wait };
}

const minutes = (/** @type {any} */ row) => (row.expiresTs - row.approvedTs) / MINUTE;

test('a block names the devices at home that the attacker contacted', async () => {
  const { box, enforcer, see, talk } = await setup();
  for (const id of [LAPTOP, NAS, GATEWAY]) talk(id, '8.8.4.4');
  talk(CAM, LAPTOP);
  talk(CAM, LAPTOP, 53);
  talk(CAM, GATEWAY);
  talk(CAM, '192.168.1.99');
  box.now += 10 * MINUTE;
  talk(CAM, NAS);
  talk(NAS, LAPTOP);
  await see();
  const [row] = enforcer.active();
  assert.deepStrictEqual(row.touched, [NAS, LAPTOP], 'no gateway, and no empty address');
  assert.match(box.notices.at(-1).message, /it contacted Storage and Laptop\. Check that too\.$/);
  row.touched.length = 0;
  assert.strictEqual(enforcer.active()[0].touched.length, 2, 'a caller gets a copy');
});

test('contacts are forgotten after an hour, and memory stays bounded', async () => {
  const { box, enforcer, see, talk } = await setup();
  talk(LAPTOP, '8.8.4.4');
  talk(CAM, LAPTOP);
  box.now += HOUR + 1;
  await see();
  assert.deepStrictEqual(enforcer.active()[0].touched, []);
  assert.doesNotMatch(box.notices.at(-1).message, /contacted/);

  const contacts = new Contacts();
  const flow = (/** @type {string} */ device, /** @type {string} */ srcIp, dstIp = '10.0.0.1') =>
    contacts.observe({ type: 'flow', direction: 'out', device, srcIp, dstIp }, 1);
  for (let i = 0; i < 2000; i += 1) flow(`d${i}`, `10.1.${i >> 8}.${i & 255}`);
  assert.strictEqual(contacts.places.size, 1024);
  for (let i = 1000; i < 2000; i += 1) flow('scanner', '10.2.0.1', `10.1.${i >> 8}.${i & 255}`);
  assert.strictEqual(contacts.of('scanner', 1).length, 64);
  flow('target', '10.3.0.1');
  for (let i = 0; i < 600; i += 1) flow(`c${i}`, '8.8.8.8', '10.3.0.1');
  assert.strictEqual(contacts.devices.size, 512);
  for (const odd of [{}, { type: 'flow', direction: 'in' }, { type: 'flow', direction: 'out' }]) {
    contacts.observe({ device: 'x', ...odd }, 1);
  }
});

test('two different attacks make the block longer, the same one twice does not', async () => {
  const { box, enforcer, see } = await setup();
  await see('horizontal-scan');
  await see('horizontal-scan');
  assert.strictEqual(minutes(enforcer.active()[0]), 10);
  assert.doesNotMatch(box.notices.at(-1).message, /different attacks/);

  const other = await setup();
  await other.see('egress-flood');
  await other.see('horizontal-scan');
  assert.strictEqual(minutes(other.enforcer.active()[1]), 60);
  assert.match(other.box.notices.at(-1).message, /2 different attacks were seen/);
});

test('old, soft, untrusted, and refused reasons do not make a block longer', async () => {
  const old = await setup();
  await old.see('egress-flood');
  old.box.now += HOUR;
  await old.see();
  assert.strictEqual(minutes(old.enforcer.active()[0]), 10, 'an hour is over');

  const soft = await setup();
  await soft.see('fan-out');
  await soft.see();
  assert.strictEqual(minutes(soft.enforcer.active()[1]), 10);

  const untrusted = await setup();
  untrusted.enforcer.askFirst('egress-flood', { by });
  await untrusted.see('egress-flood');
  await untrusted.see();
  assert.strictEqual(minutes(untrusted.enforcer.active()[0]), 10);

  const undone = await setup();
  await undone.see('egress-flood');
  await undone.enforcer.undo(undone.enforcer.active()[0].id, { by });
  await undone.see('egress-flood');
  await undone.see();
  assert.strictEqual(minutes(undone.enforcer.active()[0]), 10);
});

test('with watchAfter a device comes back slowly, then at full speed', async () => {
  const { box, enforcer, see, wait } = await setup({ watchAfter: true });
  await see();
  await wait(10 * MINUTE);
  assert.match(box.notices.at(-1).message, /back online.*stays slow for 10 minutes more/);
  const [row] = enforcer.active();
  assert.strictEqual(row.action, 'slow-device');
  assert.strictEqual(row.watch, true);
  assert.match(box.scripts.at(-1) || '', /slowed/);
  assert.strictEqual(enforcer.audit().at(-1)?.event, 'watched');
  assert.strictEqual(box.notices.length, 2, 'one message, not two');
  await wait(10 * MINUTE);
  assert.deepStrictEqual(enforcer.active(), []);
  assert.match(box.notices.at(-1).message, /full speed again/);
});

test('an attack while a device is watched is blocked again, for longer', async () => {
  const { enforcer, see, wait } = await setup({ watchAfter: true });
  await see();
  await wait(10 * MINUTE);
  await see();
  const block = enforcer.active().find((row) => row.action === 'isolate-device');
  assert.strictEqual(minutes(block), 60);
});

test('no watching without the option, after an undo, a stop, or a block by a person', async () => {
  const off = await setup();
  await off.see();
  await off.wait(10 * MINUTE);
  assert.deepStrictEqual(off.enforcer.active(), []);

  const undone = await setup({ watchAfter: true });
  await undone.see();
  await undone.enforcer.undo(undone.enforcer.active()[0].id, { by });
  await undone.wait(HOUR);
  assert.deepStrictEqual(undone.enforcer.active(), []);

  const stopped = await setup({ watchAfter: true });
  await stopped.see();
  await stopped.enforcer.stop({ by });
  await stopped.wait(HOUR);
  assert.deepStrictEqual(stopped.enforcer.active(), []);

  const person = await setup({ watchAfter: true, mode: 'approve' });
  await person.see();
  await person.enforcer.approve(person.enforcer.pending()[0].id, { by });
  await person.wait(10 * MINUTE);
  assert.deepStrictEqual(person.enforcer.active(), []);
  await assert.rejects(setup({ watchAfter: 'yes' }), { code: 'OPTIONS_ARE_INVALID' });
});

test('a detector can ask first for one device, and still protect the others', async () => {
  const { enforcer, see } = await setup();
  enforcer.askFirst('horizontal-scan', { by, device: CAM });
  enforcer.askFirst('horizontal-scan', { by, device: CAM });
  assert.deepStrictEqual(enforcer.status().askFirst, []);
  assert.deepStrictEqual(enforcer.status().askFirstFor, [
    { detector: 'horizontal-scan', device: CAM },
  ]);
  assert.strictEqual(enforcer.audit().filter((row) => row.event === 'ask-first').length, 1);
  await see('horizontal-scan', CAM);
  await see('horizontal-scan', LAPTOP);
  assert.deepStrictEqual(
    enforcer.active().map((row) => row.device),
    [LAPTOP],
  );
  enforcer.allowAuto('horizontal-scan', { by, device: NAS });
  enforcer.allowAuto('horizontal-scan', { by, device: CAM });
  await enforcer.settled();
  assert.strictEqual(enforcer.active().length, 2);
  for (const device of ['', 'x'.repeat(300), 7]) {
    const opts = /** @type {any} */ ({ by, device });
    assert.throws(() => enforcer.askFirst('horizontal-scan', opts), { code: 'DEVICE_IS_INVALID' });
  }
  for (let i = 0; i < 300; i += 1) enforcer.askFirst('spam-relay', { by, device: `d${i}` });
  assert.strictEqual(enforcer.status().askFirstFor.length, 256);
});

test('a restart keeps all of this, and a bad document is refused', async () => {
  const { box, enforcer, options, see, talk, wait } = await setup({ watchAfter: true });
  talk(LAPTOP, '8.8.4.4');
  talk(CAM, LAPTOP);
  await see();
  enforcer.askFirst('spam-relay', { by, device: NAS });
  const blocked = JSON.parse(JSON.stringify(enforcer.checkpoint()));
  await wait(10 * MINUTE);
  const watched = JSON.parse(JSON.stringify(enforcer.checkpoint()));
  assert.strictEqual(watched.active[0].watch, true);

  const next = createEnforcer(options);
  next.restore(watched);
  await next.start();
  assert.deepStrictEqual(next.active(), enforcer.active());
  assert.deepStrictEqual(next.status().askFirstFor, [{ detector: 'spam-relay', device: NAS }]);

  box.now -= 10 * MINUTE;
  const kept = createEnforcer(options);
  kept.restore(blocked);
  assert.deepStrictEqual(kept.active()[0].touched, [LAPTOP]);

  const [row] = blocked.active;
  for (const more of [
    { active: [{ ...row, touched: [7] }] },
    { active: [{ ...row, touched: undefined }] },
    { active: [{ ...row, touched: new Array(65).fill('x') }] },
    { active: [{ ...row, watch: true }] },
    { active: [{ ...row, watch: true, action: 'slow-device', detector: 'fan-out' }] },
    { askFirstFor: undefined },
    { askFirstFor: [['no-such-detector', NAS]] },
    { askFirstFor: [['spam-relay', '']] },
    { askFirstFor: ['spam-relay'] },
  ]) {
    assert.throws(() => createEnforcer(options).restore({ ...blocked, ...more }), {
      code: 'CHECKPOINT_IS_INVALID',
    });
  }
});

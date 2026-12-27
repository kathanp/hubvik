'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createEnforcer, createFence, checkGateway } = require('../src/index.js');
const { createKernel } = require('./kernel.js');

const CAM = 'aa:bb:cc:dd:ee:01';
const PLUG = 'aa:bb:cc:dd:ee:02';
const GATEWAY = 'aa:bb:cc:dd:ee:fe';
const TABLE = 'inet hubvik_enforce';
const BAD = '203.0.113.5';
const MINUTE = 60_000;
const by = 'sam';

/** @param {string} code */
const coded = (code) => (/** @type {any} */ err) => err.code === code;

/**
 * @param {any} [opts]
 */
async function setup(opts = {}) {
  const kernel = createKernel();
  const box = { now: 1_000_000, notices: /** @type {any[]} */ ([]) };
  const enforcer = createEnforcer({
    dryRun: false,
    clock: () => box.now,
    run: kernel.run,
    read: kernel.read,
    onNotify: (/** @type {any} */ row) => void box.notices.push(row),
    protect: { macs: [GATEWAY] },
    ...opts,
  });
  await enforcer.start();
  const attack = async (detector = 'horizontal-scan', more = {}) => {
    enforcer.consider({ device: CAM, detector, data: { dstIp: BAD }, ...more });
    await enforcer.settled();
  };
  const kinds = () => box.notices.map((row) => row.kind);
  return { kernel, box, enforcer, attack, kinds };
}

test('a block that something removed is put back, and the owner is told', async () => {
  const { kernel, box, enforcer, attack, kinds } = await setup();
  await attack();
  await attack('egress-flood');
  await attack('fan-out');
  assert.deepStrictEqual(await enforcer.verify(), { checked: true, ok: true, repaired: false });
  assert.deepStrictEqual(kinds(), ['blocked', 'blocked', 'slowed']);

  box.now += MINUTE;
  kernel.tables.get(TABLE)?.sets.get('isolated')?.clear();
  assert.deepStrictEqual(await enforcer.verify(), { checked: true, ok: true, repaired: true });
  assert.deepStrictEqual(kernel.keys(TABLE, 'isolated'), [CAM]);
  assert.deepStrictEqual(kernel.keys(TABLE, 'pair4'), [`${CAM} . ${BAD}`]);
  const left = kernel.tables.get(TABLE)?.sets.get('isolated')?.get(CAM)?.timeout;
  assert.strictEqual(left, 540, 'the block still ends on time');
  assert.match(box.notices.at(-1).message, /removed the blocks of hubvik.*put back/);
  assert.strictEqual(box.notices.at(-1).urgent, true);
  assert.strictEqual(enforcer.audit().at(-1)?.event, 'repaired');

  kernel.tables.clear();
  assert.strictEqual((await enforcer.verify()).repaired, true, 'a missing table is put back');
  assert.strictEqual(kinds().filter((kind) => kind === 'repaired').length, 1, 'told once an hour');
});

test('missing rules, a sleeping table, and a block nobody made are put right', async () => {
  const { kernel, enforcer, attack } = await setup();
  await attack();
  /** @type {any} */ (kernel.tables.get(TABLE)).rules -= 1;
  assert.strictEqual((await enforcer.verify()).repaired, true);
  kernel.tables.get(TABLE)?.sets.get('isolated')?.set(PLUG, { timeout: 900, packets: 0 });
  assert.strictEqual((await enforcer.verify()).repaired, true);
  assert.deepStrictEqual(kernel.keys(TABLE, 'isolated'), [CAM]);

  const asleep = createEnforcer({
    mode: 'approve',
    dryRun: false,
    run: kernel.run,
    protect: { macs: [GATEWAY] },
    read: (/** @type {string[]} */ args) =>
      kernel
        .read(args)
        .replace(`"name":"hubvik_enforce"}`, `"name":"hubvik_enforce","flags":"dormant"}`),
  });
  await asleep.start();
  assert.deepStrictEqual(await asleep.verify(), { checked: true, ok: false, repaired: false });
});

test('the owner sees how many packets a block stopped', async () => {
  const { kernel, box, enforcer, attack } = await setup({ sameNetwork: true });
  await attack();
  assert.strictEqual(enforcer.active()[0].stopped, null, 'nothing was read yet');
  kernel.count(TABLE, 'isolated', CAM, 4000);
  kernel.count('bridge hubvik_enforce', 'isolated', CAM, 200);
  await enforcer.verify();
  assert.strictEqual(enforcer.active()[0].stopped, 4200);
  // After a repair the new table counts from zero. The total must not.
  kernel.tables.delete(TABLE);
  await enforcer.verify();
  kernel.count(TABLE, 'isolated', CAM, 10);
  await enforcer.verify();
  assert.strictEqual(enforcer.active()[0].stopped, 4210);

  const next = createEnforcer({
    dryRun: false,
    run: kernel.run,
    read: kernel.read,
    clock: () => box.now,
    onNotify() {},
    sameNetwork: true,
    protect: { macs: [GATEWAY] },
  });
  next.restore(enforcer.checkpoint());
  await next.start();
  kernel.count(TABLE, 'isolated', CAM, 5);
  await next.verify();
  assert.strictEqual(next.active()[0].stopped, 4215, 'the count survives a restart');

  box.now += 11 * MINUTE;
  enforcer.tick();
  const ended = box.notices.find((row) => row.kind === 'ended');
  assert.match(ended.message, /It stopped at least 4,210 packets\./);
  assert.strictEqual(enforcer.audit().find((row) => row.event === 'block-expired')?.packets, 4210);
});

test('tick reads the firewall once a minute, and not in practice', async () => {
  const { kernel, box, enforcer } = await setup();
  enforcer.tick();
  await enforcer.settled();
  const count = kernel.reads.length;
  assert.ok(count > 0);
  box.now += 30_000;
  enforcer.tick();
  await enforcer.settled();
  assert.strictEqual(kernel.reads.length, count);
  box.now += 30_000;
  enforcer.tick();
  await enforcer.settled();
  assert.ok(kernel.reads.length > count);

  const practice = await setup({ dryRun: true });
  practice.enforcer.tick();
  assert.deepStrictEqual(await practice.enforcer.verify(), {
    checked: false,
    ok: true,
    repaired: false,
  });
  assert.deepStrictEqual(practice.kernel.reads, []);
});

test('a firewall that cannot be read is reported, never called fine', async () => {
  const { kernel, box, enforcer, attack, kinds } = await setup();
  await attack();
  kernel.broken = true;
  assert.deepStrictEqual(await enforcer.verify(), { checked: true, ok: false, repaired: false });
  await enforcer.verify();
  assert.strictEqual(kinds().filter((kind) => kind === 'check-failed').length, 1);
  kernel.broken = false;
  assert.strictEqual((await enforcer.verify()).ok, true);
  kernel.broken = true;
  await enforcer.verify();
  assert.strictEqual(kinds().filter((kind) => kind === 'check-failed').length, 2, 'a new failure');

  const odd = await setup({ read: () => 'not json', mode: 'approve' });
  assert.strictEqual((await odd.enforcer.verify()).ok, false);
  assert.strictEqual(odd.box.notices.length, 1, 'approve mode is told too');
  assert.ok(box.notices.length > 0);
});

test('a block that is about to end is not called missing, and stop() wins', async () => {
  const { kernel, box, enforcer, attack, kinds } = await setup();
  await attack();
  box.now += 10 * MINUTE - 3000;
  kernel.tables.get(TABLE)?.sets.get('isolated')?.clear();
  assert.strictEqual((await enforcer.verify()).repaired, false);

  kernel.tables.clear();
  const read = enforcer.verify();
  const stop = enforcer.stop({ by });
  await Promise.all([read, stop]);
  assert.strictEqual(kernel.tables.has(TABLE), false);
  assert.ok(!kinds().includes('repaired'));
  assert.strictEqual((await enforcer.verify()).checked, false);
});

test('repair mode opens only the update servers, and closes again', async () => {
  const { kernel, box, enforcer, attack } = await setup();
  await attack();
  const [{ id }] = enforcer.active();
  await enforcer.repair(id, { by, places: ['update.maker.example', '198.51.100.9'] });
  assert.deepStrictEqual(kernel.keys(TABLE, 'repair4'), [`${CAM} . 198.51.100.9`]);
  const dns = async (/** @type {string} */ qname, /** @type {string} */ value, device = CAM) => {
    enforcer.observe({ type: 'dns', device, qname, answers: [{ type: 'A', value }] });
    await enforcer.settled();
  };
  await dns('update.maker.example', '198.51.100.1');
  await dns('update.maker.example', '2001:db8::1');
  await dns('update.maker.example', '192.168.1.1');
  await dns('evil.example', '198.51.100.66');
  await dns('update.maker.example', '198.51.100.67', PLUG);
  assert.deepStrictEqual(kernel.keys(TABLE, 'repair4'), [
    `${CAM} . 198.51.100.9`,
    `${CAM} . 198.51.100.1`,
  ]);
  assert.deepStrictEqual(kernel.keys(TABLE, 'repair6'), [`${CAM} . 2001:db8::1`]);
  assert.deepStrictEqual(kernel.keys(TABLE, 'isolated'), [CAM], 'the block itself stays');
  assert.deepStrictEqual(enforcer.active()[0].repair, {
    places: ['update.maker.example', '198.51.100.9'],
    by,
  });

  kernel.tables.clear();
  await enforcer.verify();
  assert.strictEqual(kernel.keys(TABLE, 'repair4').length, 2, 'a repair brings them back too');

  const next = createEnforcer({
    dryRun: false,
    run: kernel.run,
    clock: () => box.now,
    onNotify() {},
    protect: { macs: [GATEWAY] },
  });
  next.restore(enforcer.checkpoint());
  await next.start();
  assert.deepStrictEqual(kernel.keys(TABLE, 'repair4'), [`${CAM} . 198.51.100.9`]);

  await next.endRepair(id, { by });
  assert.deepStrictEqual(kernel.keys(TABLE, 'repair4'), []);
  assert.deepStrictEqual(kernel.keys(TABLE, 'isolated'), [CAM]);
  await next.repair(id, { by, places: ['198.51.100.9'] });
  await next.undo(id, { by });
  assert.deepStrictEqual(kernel.keys(TABLE, 'repair4'), [], 'undo leaves no hole behind');
});

test('repair mode refuses what would open too much', async () => {
  const { kernel, enforcer, attack } = await setup();
  await attack();
  await attack('egress-flood');
  const [cut, pair] = enforcer.active();
  for (const places of [[], ['198.51.100.0/24'], ['192.168.1.1'], ['*'], [5], undefined]) {
    await assert.rejects(
      enforcer.repair(cut.id, /** @type {any} */ ({ by, places })),
      coded('PLACE_IS_INVALID'),
    );
  }
  const places = ['update.maker.example'];
  await assert.rejects(enforcer.repair(pair.id, { by, places }), coded('BLOCK_NOT_FOUND'));
  await assert.rejects(enforcer.endRepair('nope', { by }), coded('BLOCK_NOT_FOUND'));
  await assert.rejects(
    enforcer.repair(cut.id, /** @type {any} */ ({ places })),
    coded('BY_IS_REQUIRED'),
  );

  await enforcer.repair(cut.id, { by, places });
  for (let i = 0; i < 90; i += 1) {
    const answers = [{ type: 'A', value: `198.51.100.${i + 1}` }];
    enforcer.observe({ type: 'dns', device: CAM, qname: places[0], answers });
  }
  await enforcer.settled();
  assert.strictEqual(kernel.keys(TABLE, 'repair4').length, 64);

  const saved = enforcer.checkpoint();
  saved.active[0].repair = { places: ['10.0.0.1'], by };
  const next = createEnforcer({
    dryRun: false,
    run: kernel.run,
    clock: () => 1_000_000,
    onNotify() {},
    protect: { macs: [GATEWAY] },
  });
  assert.throws(() => next.restore(saved), coded('CHECKPOINT_IS_INVALID'));
});

test('a device in repair mode gets its Wi-Fi back', async () => {
  /** @type {string[]} */
  const calls = [];
  const { enforcer, attack } = await setup({
    wifi: (/** @type {string[]} */ args) => void calls.push(args.join(' ')),
  });
  await attack();
  const [{ id }] = enforcer.active();
  await enforcer.repair(id, { by, places: ['update.maker.example'] });
  assert.strictEqual(calls.at(-1), `deny_acl DEL_MAC ${CAM}`);
  await enforcer.endRepair(id, { by });
  assert.deepStrictEqual(calls.slice(-2), [`deny_acl ADD_MAC ${CAM}`, `deauthenticate ${CAM}`]);
});

test('device limits that something removed are put back', async () => {
  const kernel = createKernel();
  const box = { now: 1_000_000, notices: /** @type {any[]} */ ([]) };
  const fence = createFence({
    dryRun: false,
    run: kernel.run,
    read: kernel.read,
    clock: () => box.now,
    onNotify: (/** @type {any} */ row) => void box.notices.push(row),
    protect: { macs: [GATEWAY] },
  });
  assert.strictEqual((await fence.verify()).checked, false, 'not started');
  await fence.start();
  await fence.allowOnly(CAM, ['203.0.113.0/24'], { by });
  assert.deepStrictEqual(await fence.verify(), { checked: true, ok: true, repaired: false });
  kernel.tables.clear();
  box.now += MINUTE;
  fence.tick();
  await fence.settled();
  assert.deepStrictEqual(kernel.keys('inet hubvik_fence', 'fenced'), [CAM]);
  assert.strictEqual(box.notices.at(-1).kind, 'repaired');
  kernel.broken = true;
  assert.strictEqual((await fence.verify()).ok, false);
  assert.strictEqual(box.notices.at(-1).kind, 'check-failed');
});

test('checkGateway says in plain words what is wrong, and changes nothing', async () => {
  const kernel = createKernel();
  /** @type {string[]} */
  const scripts = [];
  let offload = false;
  let old = false;
  const read = (/** @type {string[]} */ args, /** @type {string | undefined} */ input) => {
    if (args[0] === '-c') {
      if (old) throw new Error('Protocol error');
      scripts.push(String(input));
      return '';
    }
    if (args[2] === 'flowtables') {
      const rows = offload ? [{ flowtable: { name: 'ft' } }] : [];
      return JSON.stringify({ nftables: [{ metainfo: {} }, ...rows] });
    }
    return kernel.read(args);
  };
  const good = await checkGateway({ read, sameNetwork: true });
  assert.strictEqual(good.ok, true);
  assert.deepStrictEqual(
    good.checks.map((row) => row.name),
    ['nftables', 'blocks', 'limits', 'same-network', 'offload'],
  );
  assert.ok(scripts.length === 3 && kernel.tables.size === 0);
  offload = true;
  old = true;
  const bad = await checkGateway({ read });
  assert.strictEqual(bad.ok, false);
  assert.deepStrictEqual(
    bad.checks.filter((row) => !row.ok).map((row) => row.name),
    ['blocks', 'limits', 'offload'],
  );
  assert.match(bad.checks.at(-1)?.message || '', /Flow offload is on/);
  await assert.rejects(checkGateway(/** @type {any} */ ({})), coded('OPTIONS_ARE_INVALID'));
  await assert.rejects(checkGateway(/** @type {any} */ (null)), coded('OPTIONS_ARE_INVALID'));
});

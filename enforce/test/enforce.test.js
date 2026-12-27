'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createEngine, detectors } = require('../../packages/core/src/index.js');
const { createEnforcer, EnforceError, PLAYBOOK } = require('../src/index.js');

const CAM = 'aa:bb:cc:dd:ee:01';
const GATEWAY = 'aa:bb:cc:dd:ee:fe';
const BAD = '203.0.113.5';
const MINUTE = 60_000;
const by = 'sam';

/**
 * An enforcer in approve mode with a hand-moved clock and a recording `run`.
 * @param {any} [opts]
 */
function setup(opts = {}) {
  const box = { now: 1_000_000, scripts: /** @type {string[]} */ ([]), fail: false };
  const enforcer = createEnforcer({
    mode: 'approve',
    dryRun: false,
    clock: () => box.now,
    run: async (/** @type {string} */ script) => {
      if (box.fail) throw new Error('nft exited 1');
      box.scripts.push(script);
    },
    protect: { macs: [GATEWAY] },
    ...opts,
  });
  return { box, enforcer };
}

/** @param {any} [more] */
function scan(more) {
  return { id: '1', device: CAM, detector: 'horizontal-scan', severity: 'critical', ...more };
}

/**
 * @param {string} value
 * @param {any} [more]
 */
function indicator(value, more) {
  return { device: CAM, detector: 'threat-intel-match', data: { type: 'ip', value }, ...more };
}

/** @param {string} code */
function coded(code) {
  return (/** @type {any} */ err) => err instanceof EnforceError && err.code === code;
}

test('every playbook id is live, and only a hard rule can block', () => {
  const byId = new Map(Object.entries(detectors));
  for (const [id, { action, firstStep }] of Object.entries(PLAYBOOK)) {
    const det = byId.get(id);
    assert.ok(det, `${id} is not in core`);
    assert.strictEqual(det.hardRule === true, action !== 'slow-device', `${id} hard rule`);
    assert.notStrictEqual(det.meta.mode, 'shadow', `${id} is a shadow detector`);
    assert.ok(!id.startsWith('ot-'));
    assert.ok(['isolate-device', 'block-destination', 'slow-device'].includes(action));
    assert.ok([0, 1, 2].includes(firstStep));
  }
});

test('a scan seen by the real engine becomes a proposal and blocks nothing', async () => {
  const { box, enforcer } = setup();
  await enforcer.start();
  const engine = createEngine({ learnMs: 0, tiers: ['T0', 'T1'] });
  engine.on('anomaly', (/** @type {any} */ row) => enforcer.consider(row));
  const flow = (/** @type {number} */ ts, /** @type {string} */ dstIp) =>
    engine.feed({
      type: 'flow',
      device: CAM,
      ts,
      srcIp: '192.0.2.10',
      srcPort: 50_000,
      dstIp,
      dstPort: 80,
      proto: 'tcp',
      direction: 'out',
      bytesOut: 40,
      bytesIn: 40,
      pktsOut: 1,
      pktsIn: 1,
      durationMs: 10,
    });
  flow(1_000, '10.1.0.1');
  engine.lock(CAM);
  for (let i = 1; i <= 21; i += 1) flow(2_000 + i, `10.2.0.${i}`);
  const rows = enforcer.pending();
  assert.deepStrictEqual(
    rows.map((/** @type {any} */ row) => row.action),
    ['slow-device', 'isolate-device'],
  );
  assert.match(rows[1].summary, /Cut aa:bb:cc:dd:ee:01 off/);
  assert.strictEqual(box.scripts.length, 1, 'only start() ran a script');
});

test('dry-run is the default, returns the script, and never calls run', async () => {
  let calls = 0;
  const enforcer = createEnforcer({ mode: 'approve', run: () => (calls += 1), clock: () => 5 });
  const { script } = await enforcer.start();
  assert.match(script, /table inet hubvik_enforce/);
  const row = enforcer.consider(scan());
  const done = await enforcer.approve(row.id, { by });
  assert.strictEqual(done.dryRun, true);
  assert.match(done.script, /isolated \{ aa:bb:cc:dd:ee:01 timeout 600s \}/);
  assert.strictEqual(enforcer.active().length, 1);
  await enforcer.stop({ by });
  assert.strictEqual(calls, 0);
});

test('real blocking needs run and a protected gateway, and auto needs onNotify', () => {
  const real = { mode: 'approve', dryRun: false };
  assert.throws(() => createEnforcer(real), coded('OPTIONS_ARE_INVALID'));
  assert.throws(() => createEnforcer(), /onNotify/);
  assert.throws(
    () => createEnforcer({ ...real, run() {} }),
    (/** @type {any} */ err) => /protect\.macs/.test(err.message),
  );
  for (const opts of [
    null,
    { mode: 'dry-run' },
    { dryRun: 'no' },
    { autoSteps: [1000, 2000] },
    { autoSteps: [2000, 1000, 3000] },
    { autoSteps: [1000, 2000, 25 * 60 * MINUTE] },
    { autoDetectors: ['new-destination'] },
    { autoDetectors: ['ot-dangerous-op'] },
    { onNotify: 'mail' },
    { ttlMs: 0 },
    { ttlMs: 1.5 },
    { maxTtlMs: 25 * 60 * MINUTE },
    { ttlMs: 2 * MINUTE, maxTtlMs: MINUTE },
    { clock: 5 },
    { protect: null },
    { protect: { devices: 'lock' } },
    { protect: { macs: ['router'] } },
    { protect: { addresses: ['192.168.1.300'] } },
    { protect: { addresses: ['192.168.1.0/33'] } },
    { protect: { addresses: ['192.168.1.0/24/1'] } },
  ]) {
    const full = opts && { mode: 'approve', ...opts };
    assert.throws(() => createEnforcer(full), coded('OPTIONS_ARE_INVALID'), JSON.stringify(opts));
  }
});

test('an approved block names a person, has an end, and is listed until then', async () => {
  const { box, enforcer } = setup();
  const row = enforcer.consider(indicator(BAD));
  await assert.rejects(enforcer.approve(row.id, { by }), coded('ENFORCER_NOT_STARTED'));
  await enforcer.start();
  for (const opts of [undefined, {}, { by: ' ' }, { by: 'x'.repeat(65) }]) {
    await assert.rejects(enforcer.approve(row.id, opts), coded('BY_IS_REQUIRED'));
  }
  for (const ttlMs of [999, Number.NaN, Infinity, 25 * 60 * MINUTE]) {
    await assert.rejects(enforcer.approve(row.id, { by, ttlMs }), coded('TTL_IS_INVALID'));
  }
  const done = await enforcer.approve(row.id, { by, ttlMs: 2 * MINUTE });
  assert.strictEqual(done.status, 'active');
  assert.strictEqual(done.approvedBy, by);
  assert.strictEqual(
    box.scripts.at(-1),
    'add element inet hubvik_enforce pair4 { aa:bb:cc:dd:ee:01 . 203.0.113.5 timeout 120s }\n',
  );
  await assert.rejects(enforcer.approve(row.id, { by }), coded('PROPOSAL_NOT_FOUND'));
  box.now += 2 * MINUTE;
  assert.deepStrictEqual(enforcer.active(), []);
  assert.strictEqual(enforcer.audit().at(-1).event, 'block-expired');
});

test('nothing on the protect list is ever proposed', () => {
  const { enforcer } = setup({
    macOf: (/** @type {string} */ id) => (id === 'router' ? GATEWAY.toUpperCase() : CAM),
    protect: {
      devices: ['front-door-lock'],
      macs: [GATEWAY],
      addresses: ['9.9.9.9', '198.51.100.0/24', '2001:db8:1::/48'],
    },
  });
  assert.strictEqual(enforcer.consider(scan({ device: 'front-door-lock' })), null);
  assert.strictEqual(enforcer.consider(scan({ device: 'router' })), null);
  for (const ip of ['9.9.9.9', '198.51.100.77', '::ffff:9.9.9.9', '2001:db8:1::5']) {
    assert.strictEqual(enforcer.consider(indicator(ip)), null, ip);
  }
  for (const row of enforcer.audit()) assert.strictEqual(row.reason, 'protected');
  assert.strictEqual(enforcer.audit().length, 6);
});

test('unusable or hostile input never becomes a proposal', () => {
  const { enforcer } = setup();
  const never = ['127.0.0.1', '0.0.0.0', '169.254.1.1', '224.0.0.1', '255.255.255.255'];
  never.push('::1', '::', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1');
  for (const ip of never) assert.strictEqual(enforcer.consider(indicator(ip)), null, ip);
  for (const text of [
    'evil.example',
    '203.0.113.0/24',
    'fe80::1%eth0',
    '1.2.3.4 } ; flush ruleset',
  ]) {
    assert.strictEqual(enforcer.consider(indicator(text)), null, text);
  }
  for (const device of [
    'camera',
    'ff:ff:ff:ff:ff:ff',
    '01:00:5e:00:00:01',
    '00:00:00:00:00:00',
    '__proto__',
  ]) {
    assert.strictEqual(enforcer.consider(scan({ device })), null, device);
  }
  for (const row of [
    null,
    'x',
    {},
    scan({ shadow: true }),
    scan({ device: 5 }),
    scan({ detector: 'constructor' }),
    scan({ detector: '__proto__' }),
    scan({ detector: 'ot-dangerous-op' }),
    scan({ detector: 'new-destination' }),
    { device: CAM, detector: 'threat-intel-match' },
  ]) {
    assert.strictEqual(enforcer.consider(row), null);
  }
  assert.deepStrictEqual(enforcer.pending(), []);
});

test('the same target is one proposal, and IPv6 spellings are the same target', () => {
  const { enforcer } = setup();
  const first = enforcer.consider(indicator('2001:db8::5'));
  const again = enforcer.consider(indicator('2001:0DB8:0:0::5'));
  assert.strictEqual(again.id, first.id);
  assert.strictEqual(again.count, 2);
  assert.strictEqual(enforcer.consider(indicator(BAD)).family, 'ipv4');
  assert.strictEqual(enforcer.pending().length, 2);
});

test('a proposal lapses, and a rejected target stays quiet for a day', () => {
  const { box, enforcer } = setup();
  const stale = enforcer.consider(scan());
  box.now += 60 * MINUTE;
  assert.deepStrictEqual(enforcer.pending(), []);
  assert.throws(() => enforcer.reject(stale.id, { by }), coded('PROPOSAL_NOT_FOUND'));
  const fresh = enforcer.consider(scan());
  assert.throws(() => enforcer.reject(fresh.id, {}), coded('BY_IS_REQUIRED'));
  enforcer.reject(fresh.id, { by });
  assert.strictEqual(enforcer.consider(scan()), null);
  box.now += 24 * 60 * MINUTE;
  assert.ok(enforcer.consider(scan()));
});

test('every cap holds', async () => {
  const { box, enforcer } = setup({ maxPending: 2, maxActive: 2, maxPerHour: 3, auditCap: 5 });
  await enforcer.start();
  const next = (/** @type {number} */ n) => enforcer.consider(indicator(`203.0.113.${n}`));
  const a = next(1);
  const b = next(2);
  assert.strictEqual(next(3), null);
  assert.strictEqual(enforcer.audit().at(-1).reason, 'pending-full');
  await enforcer.approve(a.id, { by });
  await enforcer.approve(b.id, { by });
  const c = next(3);
  await assert.rejects(enforcer.approve(c.id, { by }), coded('TOO_MANY_ACTIVE'));
  await enforcer.undo(a.id, { by });
  await enforcer.approve(c.id, { by });
  await enforcer.undo(b.id, { by });
  const d = next(4);
  await assert.rejects(enforcer.approve(d.id, { by }), coded('TOO_MANY_PER_HOUR'));
  assert.strictEqual(enforcer.audit().length, 5);
  box.now += 60 * MINUTE;
  assert.ok((await enforcer.approve(next(5).id, { by })).id);
  for (let i = 10; i < 20; i += 1) enforcer.reject(next(i).id, { by });
  assert.strictEqual(enforcer._quiet.size, 2);
});

test('a failed run stays listed as unconfirmed and can be undone', async () => {
  const { box, enforcer } = setup();
  await enforcer.start();
  const row = enforcer.consider(scan());
  box.fail = true;
  await assert.rejects(
    enforcer.approve(row.id, { by }),
    (/** @type {any} */ err) => err.code === 'RUN_FAILED' && /nft exited 1/.test(err.cause.message),
  );
  assert.strictEqual(enforcer.active()[0].status, 'unconfirmed');
  assert.deepStrictEqual(enforcer.checkpoint().active, []);
  await assert.rejects(enforcer.undo(row.id, { by }), coded('RUN_FAILED'));
  assert.strictEqual(enforcer.active().length, 1);
  box.fail = false;
  await enforcer.undo(row.id, { by });
  assert.match(box.scripts.at(-1) || '', /^add element .*\ndelete element .*\n$/);
  assert.deepStrictEqual(enforcer.active(), []);
  await assert.rejects(enforcer.undo(row.id, { by }), coded('BLOCK_NOT_FOUND'));
});

test('stop removes the table, clears blocks, and refuses approvals until start', async () => {
  const { box, enforcer } = setup();
  await enforcer.start();
  await enforcer.approve(enforcer.consider(scan()).id, { by });
  const waiting = enforcer.consider(indicator(BAD));
  await assert.rejects(enforcer.stop({}), coded('BY_IS_REQUIRED'));
  await enforcer.stop({ by });
  assert.strictEqual(
    box.scripts.at(-1),
    'add table inet hubvik_enforce\ndelete table inet hubvik_enforce\n',
  );
  assert.deepStrictEqual(enforcer.active(), []);
  await assert.rejects(enforcer.approve(waiting.id, { by }), coded('ENFORCER_NOT_STARTED'));
  await enforcer.start();
  assert.strictEqual((await enforcer.approve(waiting.id, { by })).status, 'active');
});

test('the kill switch does not wait for a command that hangs', async () => {
  /** @type {string[]} */
  const scripts = [];
  /** @type {(value?: unknown) => void} */
  let release = () => {};
  let hang = false;
  const { enforcer } = setup({
    run: (/** @type {string} */ script) => {
      scripts.push(script);
      if (!hang || script.startsWith('add table')) return undefined;
      return new Promise((resolve) => (release = resolve));
    },
  });
  await enforcer.start();
  hang = true;
  const stuck = enforcer.approve(enforcer.consider(scan()).id, { by });
  const outcome = assert.rejects(stuck, coded('ENFORCER_STOPPED'));
  await new Promise((resolve) => setImmediate(resolve));
  await enforcer.stop({ by });
  assert.match(scripts.at(-1) || '', /delete table/);
  release();
  await outcome;
  assert.deepStrictEqual(enforcer.active(), []);
});

test('a stop during start leaves no table behind', async () => {
  /** @type {string[]} */
  const scripts = [];
  /** @type {(value?: unknown) => void} */
  let release = () => {};
  const { enforcer } = setup({
    run: (/** @type {string} */ script) => {
      scripts.push(script);
      if (scripts.length > 1) return undefined;
      return new Promise((resolve) => (release = resolve));
    },
  });
  const starting = assert.rejects(enforcer.start(), coded('ENFORCER_STOPPED'));
  await new Promise((resolve) => setImmediate(resolve));
  await enforcer.stop({ by });
  release();
  await starting;
  assert.match(scripts.at(-1) || '', /^add table .*\ndelete table .*\n$/);
});

test('a checkpoint puts a block back with only the time it had left', async () => {
  const first = setup();
  await first.enforcer.start();
  await first.enforcer.approve(first.enforcer.consider(scan()).id, { by });
  const short = first.enforcer.consider(indicator(BAD));
  await first.enforcer.approve(short.id, { by, ttlMs: MINUTE });
  const saved = JSON.parse(JSON.stringify(first.enforcer.checkpoint()));

  const second = setup();
  second.box.now += 4 * MINUTE;
  second.enforcer.restore(saved);
  assert.throws(() => second.enforcer.restore(saved), coded('RESTORE_AFTER_START'));
  await second.enforcer.start();
  assert.match(second.box.scripts[0], /isolated \{ aa:bb:cc:dd:ee:01 timeout 360s \}/);
  assert.doesNotMatch(second.box.scripts[0], /203\.0\.113\.5/);
  assert.strictEqual(second.enforcer.active().length, 1);
  assert.strictEqual(second.enforcer.consider(scan()).status, 'active');
});

test('a tampered checkpoint is refused whole', async () => {
  const source = setup();
  await source.enforcer.start();
  await source.enforcer.approve(source.enforcer.consider(indicator(BAD)).id, { by });
  const good = source.enforcer.checkpoint();
  const row = good.active[0];
  for (const active of [
    'x',
    [null],
    [row, row],
    [{ ...row, mac: GATEWAY }],
    [{ ...row, mac: 'aa' }],
    [{ ...row, address: '127.0.0.1' }],
    [{ ...row, address: 'x } ; flush ruleset' }],
    [{ ...row, action: 'isolate-device' }],
    [{ ...row, detector: '__proto__' }],
    [{ ...row, approvedBy: '' }],
    [{ ...row, automatic: true }],
    [{ ...row, automatic: 1 }],
    [{ ...row, reasons: [] }],
    [{ ...row, reasons: [row.detector, row.detector] }],
    [{ ...row, reasons: [row.detector, 'horizontal-scan'] }],
    [{ ...row, approvedTs: row.approvedTs + 1 }],
    [{ ...row, expiresTs: null }],
    [{ ...row, expiresTs: row.approvedTs + 25 * 60 * MINUTE }],
    Array.from({ length: 33 }, (_, i) => ({ ...row, id: `x-${i}` })),
  ]) {
    const { enforcer } = setup();
    assert.throws(() => enforcer.restore({ ...good, active }), coded('CHECKPOINT_IS_INVALID'));
    assert.deepStrictEqual(enforcer.active(), []);
  }
  for (const data of [
    null,
    {},
    { ...good, v: 2 },
    { ...good, dryRun: undefined },
    { ...good, paused: 1 },
    { ...good, quiet: [['k', Infinity]] },
    { ...good, quiet: [['k', 1e15]] },
    { ...good, quiet: [[5, 1]] },
    { ...good, strikes: [['k', 3, 1]] },
    { ...good, strikes: [['k', 1]] },
    { ...good, strikes: 'x' },
    { ...good, askFirst: ['nope'] },
    { ...good, offWifi: ['a; reboot'] },
    { ...good, offWifi: undefined },
  ]) {
    assert.throws(() => setup().enforcer.restore(data), coded('CHECKPOINT_IS_INVALID'));
  }
});

test('a new proposal never reuses the id of a restored block', async () => {
  const first = setup();
  await first.enforcer.start();
  await first.enforcer.approve(first.enforcer.consider(scan()).id, { by });
  const second = setup();
  second.enforcer.restore(first.enforcer.checkpoint());
  const fresh = second.enforcer.consider(indicator(BAD));
  assert.notStrictEqual(fresh.id, second.enforcer.active()[0].id);
});

test('the audit hook sees every step and a throwing hook changes nothing', async () => {
  /** @type {string[]} */
  const events = [];
  const { enforcer } = setup({
    onAudit: (/** @type {any} */ row) => {
      events.push(row.event);
      throw new Error('disk full');
    },
  });
  await enforcer.start();
  const row = enforcer.consider(scan());
  await enforcer.approve(row.id, { by });
  await enforcer.undo(row.id, { by });
  await enforcer.stop({ by });
  assert.deepStrictEqual(events, ['started', 'proposed', 'applied', 'undone', 'stopped']);
  assert.strictEqual(enforcer.audit()[2].by, by);
});

test('the ESM entry exports the same functions', async () => {
  const esm = await import('../src/index.mjs');
  assert.strictEqual(esm.createEnforcer, createEnforcer);
  assert.strictEqual(esm.default.PLAYBOOK, PLAYBOOK);
  assert.strictEqual(esm.EnforceError, EnforceError);
});

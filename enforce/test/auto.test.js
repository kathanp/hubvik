'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createEngine } = require('../../packages/core/src/index.js');
const { createEnforcer, PLAYBOOK } = require('../src/index.js');

const CAM = 'aa:bb:cc:dd:ee:01';
const GATEWAY = 'aa:bb:cc:dd:ee:fe';
const BAD = '203.0.113.5';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const by = 'sam';

/**
 * A started automatic enforcer with a hand-moved clock.
 * @param {any} [opts]
 */
async function setup(opts = {}) {
  const box = {
    now: 1_000_000,
    fail: false,
    scripts: /** @type {string[]} */ ([]),
    notices: /** @type {any[]} */ ([]),
  };
  const enforcer = createEnforcer({
    dryRun: false,
    clock: () => box.now,
    run: async (/** @type {string} */ script) => {
      if (box.fail) throw new Error('nft exited 1');
      box.scripts.push(script);
    },
    onNotify: (/** @type {any} */ notice) => void box.notices.push(notice),
    protect: { macs: [GATEWAY], devices: ['front-door-lock'] },
    ...opts,
  });
  await enforcer.start();
  box.scripts.length = 0;
  /** @param {any} anomaly */
  const see = async (anomaly) => {
    const row = enforcer.consider(anomaly);
    await enforcer.settled();
    return row;
  };
  return { box, enforcer, see };
}

/**
 * @param {string} [detector]
 * @param {any} [more]
 */
function attack(detector = 'horizontal-scan', more = {}) {
  return { device: CAM, detector, data: { dstIp: BAD }, ...more };
}

/** @param {number} n */
const mac = (n) => `aa:bb:cc:dd:ee:${String(n).padStart(2, '0')}`;

test('a scan seen by the real engine is blocked with no person, then the owner is told', async () => {
  const { box, enforcer } = await setup({ nameOf: () => 'Garage camera' });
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
  await enforcer.settled();
  assert.deepStrictEqual(box.scripts, [
    'add element inet hubvik_enforce slowed { aa:bb:cc:dd:ee:01 timeout 600s }\n',
    'add element inet hubvik_enforce isolated { aa:bb:cc:dd:ee:01 timeout 600s }\n',
  ]);
  assert.strictEqual(box.notices.length, 2);
  assert.strictEqual(box.notices[0].kind, 'slowed');
  assert.strictEqual(box.notices[0].urgent, false);
  const [, notice] = box.notices;
  assert.strictEqual(notice.kind, 'blocked');
  assert.strictEqual(notice.urgent, true);
  assert.strictEqual(
    notice.message,
    'Blocked: Garage camera was scanning for other devices to attack. It is cut off from the ' +
      'internet and other routed networks for 10 minutes.',
  );
  const [, row] = enforcer.active();
  assert.strictEqual(row.id, notice.id);
  assert.strictEqual(row.automatic, true);
  assert.strictEqual(row.approvedBy, null);
});

test('something only unusual is never touched', async () => {
  const { box, enforcer, see } = await setup();
  for (const id of ['new-destination', 'wrong-time', 'new-port', 'new-protocol', 'went-silent']) {
    assert.strictEqual(await see(attack(id)), null);
  }
  assert.deepStrictEqual(box.scripts, []);
  assert.deepStrictEqual(box.notices, []);
  assert.deepStrictEqual(enforcer.pending(), []);
});

test('practice mode is the default, reports the same decision, and never calls run', async () => {
  let calls = 0;
  let now = 1_000_000;
  /** @type {any[]} */
  const notices = [];
  const enforcer = createEnforcer({
    run: () => (calls += 1),
    clock: () => now,
    onNotify: (/** @type {any} */ row) => void notices.push(row),
  });
  await enforcer.start();
  enforcer.consider(attack());
  await enforcer.settled();
  assert.strictEqual(calls, 0);
  assert.match(notices[0].message, /^Practice, nothing was changed\. Would have blocked/);
  assert.strictEqual(notices[0].dryRun, true);
  now += HOUR;
  enforcer.tick();
  assert.match(
    notices[1].message,
    /^Practice, nothing was changed\. The block on .* would have ended/,
  );
  assert.deepStrictEqual(enforcer.status(), {
    mode: 'auto',
    dryRun: true,
    started: true,
    paused: false,
    askFirst: [],
    askFirstFor: [],
  });
});

test('a protected device is left connected and the owner is warned once an hour', async () => {
  const { box, see } = await setup();
  const lock = attack('brute-force-out', { device: 'front-door-lock' });
  for (let i = 0; i < 5; i += 1) await see(lock);
  assert.deepStrictEqual(box.scripts, []);
  assert.strictEqual(box.notices.length, 1);
  assert.strictEqual(box.notices[0].urgent, true);
  assert.match(box.notices[0].message, /^NOT blocked: front-door-lock .*protected list/);
  box.now += HOUR;
  await see(lock);
  assert.strictEqual(box.notices.length, 2);
});

test('an attack that comes back is blocked for longer each time, then starts over', async () => {
  const { box, enforcer, see } = await setup();
  for (const expected of ['600s', '3600s', '86400s', '86400s']) {
    await see(attack());
    assert.match(box.scripts.at(-1) || '', new RegExp(`timeout ${expected} `));
    box.now = enforcer.active()[0].expiresTs;
    enforcer.tick();
    assert.strictEqual(box.notices.at(-1).kind, 'ended');
    assert.strictEqual(box.notices.at(-1).urgent, false);
  }
  const blocked = box.notices.filter((row) => row.kind === 'blocked');
  assert.doesNotMatch(blocked[0].message, /happened again/);
  assert.match(blocked[1].message, /happened again/);
  box.now += 24 * HOUR;
  await see(attack());
  assert.match(box.scripts.at(-1) || '', /timeout 600s /);
});

test('the first block outlasts the time a detector needs to report again', async () => {
  const seconds = ['600s', '3600s', '86400s'];
  for (const [id, play] of Object.entries(PLAYBOOK)) {
    if (!play.auto) continue;
    const { box, enforcer, see } = await setup();
    await see(attack(id));
    assert.match(box.scripts[0], new RegExp(`timeout ${seconds[play.firstStep]} `), id);
    box.now = enforcer.active()[0].expiresTs;
    enforcer.tick();
    const ended = box.notices.at(-1);
    assert.strictEqual(ended.urgent, play.firstStep === 2, id);
    if (play.firstStep === 2) assert.match(ended.message, /may not report this address/);
  }
});

test('firstStep matches how often the real detector reports the same attack', () => {
  const T0 = 1_700_000_400_000;
  const base = {
    type: 'flow',
    device: CAM,
    srcIp: '192.0.2.10',
    srcPort: 50_000,
    dstIp: '8.8.4.4',
    dstPort: 443,
    proto: 'udp',
    direction: 'out',
    bytesOut: 40,
    bytesIn: 0,
    pktsOut: 1,
    pktsIn: 0,
    durationMs: 10,
  };
  /** @type {Record<string, (ts: number) => any[]>} */
  const traffic = {
    'brute-force-out': (ts) =>
      Array.from({ length: 16 }, (_, i) => ({ ...base, ts: ts + i, proto: 'tcp', dstPort: 22 })),
    'packet-flood': (ts) => [{ ...base, ts, pktsOut: 600, bytesOut: 6000 }],
    'spam-relay': (ts) =>
      Array.from({ length: 11 }, (_, i) => ({ ...base, ts: ts + i, proto: 'tcp', dstPort: 25 })),
    'egress-flood': (ts) => [{ ...base, ts, pktsOut: 1e6, bytesOut: 1e9 }],
    'coap-amplification': (ts) => [{ ...base, ts, srcPort: 5683, bytesOut: 5000 }],
    'reflection-participation': (ts) => [{ ...base, ts, srcPort: 1900, bytesOut: 5000 }],
    'tftp-activity': (ts) => [{ ...base, ts, dstPort: 69 }],
  };
  for (const [id, make] of Object.entries(traffic)) {
    const engine = createEngine({ learnMs: 0, tiers: ['T0', 'T1'] });
    let count = 0;
    engine.on('anomaly', (/** @type {any} */ row) => {
      if (row.detector === id) count += 1;
    });
    const fires = (/** @type {number} */ ts) => {
      const before = count;
      for (const event of make(ts)) engine.feed(event);
      return count > before;
    };
    assert.ok(fires(T0), `${id} fires on its attack`);
    const steps = [fires(T0 + 10 * MINUTE), fires(T0 + 70 * MINUTE), fires(T0 + 26 * HOUR)];
    const expected = [
      [true, true, true],
      [false, true, true],
      [false, false, false],
    ];
    assert.deepStrictEqual(steps, expected[PLAYBOOK[id].firstStep], id);
  }
});

test('an undone block is not repeated for the same reason that day', async () => {
  const { box, enforcer, see } = await setup();
  const row = await see(attack());
  await enforcer.undo(row.id, { by });
  const count = box.scripts.length;
  assert.strictEqual(await see(attack()), null);
  await see(attack());
  assert.strictEqual(box.scripts.length, count);
  const quiet = box.notices.filter((item) => item.reason === 'quiet');
  assert.strictEqual(quiet.length, 1);
  assert.strictEqual(quiet[0].urgent, false);
  await see(attack('packet-flood'));
  assert.strictEqual(enforcer.active().length, 1, 'a different attack is still blocked');
  await enforcer.undo(enforcer.active()[0].id, { by });
  box.now += 24 * HOUR;
  await see(attack());
  assert.match(box.scripts.at(-1) || '', /timeout 600s /);
});

test('an undone reason cannot come back through another waiting proposal', async () => {
  const { enforcer, see } = await setup();
  const row = await see(attack('egress-flood'));
  await enforcer.undo(row.id, { by });
  await see(attack('threat-intel-match', { data: { value: BAD } }));
  await see(attack('egress-flood'));
  assert.strictEqual(enforcer.active().length, 0);
  assert.deepStrictEqual(enforcer.pending()[0].reasons, ['threat-intel-match']);
});

test('a broken name lookup does not stop a block or its message', async () => {
  const { box, enforcer, see } = await setup({
    nameOf() {
      throw new Error('no names');
    },
  });
  await see(attack());
  assert.strictEqual(enforcer.active().length, 1);
  assert.ok(box.notices[0].message.startsWith(`Blocked: ${CAM} `));
});

test('too many devices at once pauses automatic blocking until a person resumes it', async () => {
  const { box, enforcer, see } = await setup();
  for (let i = 1; i <= 5; i += 1) await see(attack('horizontal-scan', { device: mac(i) }));
  assert.strictEqual(enforcer.active().length, 3);
  assert.strictEqual(enforcer.pending().length, 2);
  assert.strictEqual(enforcer.status().paused, true);
  const paused = box.notices.filter((row) => row.kind === 'paused');
  assert.strictEqual(paused.length, 1);
  assert.strictEqual(paused[0].urgent, true);
  const [first] = enforcer.pending();
  await enforcer.approve(first.id, { by });
  assert.strictEqual(enforcer.active().length, 4, 'a person can still block');
  box.now += 30 * MINUTE;
  enforcer.tick();
  await enforcer.settled();
  assert.strictEqual(enforcer.pending().length, 1, 'time alone does not resume it');
  enforcer.resume({ by });
  await enforcer.settled();
  assert.strictEqual(enforcer.pending().length, 0);
  assert.strictEqual(enforcer.status().paused, false);
});

test('the same devices, or devices spread over time, do not pause it', async () => {
  const { box, enforcer, see } = await setup();
  for (let i = 1; i <= 8; i += 1) {
    await see(attack('horizontal-scan', { device: mac(i) }));
    await see(attack('egress-flood', { device: mac(1), data: { dstIp: `203.0.113.${i % 2}` } }));
    box.now += 5 * MINUTE;
  }
  assert.strictEqual(enforcer.status().paused, false);
});

test('the hourly limit holds the rest for a person and lifts by itself', async () => {
  const { box, enforcer, see } = await setup({ maxPerHour: 2, pendingMs: 3 * HOUR });
  for (let i = 1; i <= 3; i += 1)
    await see(attack('egress-flood', { data: { dstIp: `203.0.113.${i}` } }));
  assert.strictEqual(enforcer.active().length, 2);
  assert.strictEqual(box.notices.at(-1).reason, 'too-many-per-hour');
  assert.strictEqual(box.notices.at(-1).id, enforcer.pending()[0].id);
  box.now += HOUR;
  enforcer.tick();
  await enforcer.settled();
  assert.strictEqual(enforcer.active().length, 1);
  assert.strictEqual(enforcer.pending().length, 0);
});

test('the active limit holds the rest', async () => {
  const { box, see } = await setup({ maxActive: 1 });
  await see(attack());
  await see(attack('egress-flood'));
  assert.strictEqual(box.notices.at(-1).reason, 'too-many-active');
});

test('a bad-address list asks first, unless the host opts in', async () => {
  const hit = attack('threat-intel-match', { data: { type: 'ip', value: BAD } });
  const asks = await setup();
  await asks.see(hit);
  assert.deepStrictEqual(asks.box.scripts, []);
  assert.strictEqual(asks.box.notices[0].reason, 'not-automatic');
  await asks.enforcer.approve(asks.box.notices[0].id, { by });
  assert.strictEqual(asks.enforcer.active()[0].approvedBy, by);

  const opted = await setup({ autoDetectors: ['threat-intel-match'] });
  await opted.see(hit);
  assert.match(opted.box.scripts[0], /pair4 .* timeout 86400s/);
  await opted.see(attack());
  assert.strictEqual(opted.enforcer.active().length, 1, 'the list replaces the default');
});

test('a second detector on a waiting target can make it automatic', async () => {
  const { enforcer, see } = await setup();
  await see(attack('threat-intel-match', { data: { value: BAD } }));
  assert.strictEqual(enforcer.active().length, 0);
  await see(attack('egress-flood'));
  assert.deepStrictEqual(enforcer.active()[0].reasons, ['threat-intel-match', 'egress-flood']);
});

test('a failed firewall command warns the owner and is retried by tick', async () => {
  const { box, enforcer, see } = await setup();
  box.fail = true;
  await see(attack('tor-or-proxy', { data: { value: BAD } }));
  enforcer.tick();
  await enforcer.settled();
  assert.strictEqual(box.notices.length, 1, 'one warning, not one per try');
  assert.strictEqual(box.notices[0].reason, 'run-failed');
  assert.strictEqual(enforcer.active()[0].status, 'unconfirmed');
  box.fail = false;
  box.now += MINUTE;
  enforcer.tick();
  await enforcer.settled();
  assert.strictEqual(enforcer.active()[0].status, 'active');
  assert.match(box.scripts[0], /timeout 86340s/);
  assert.strictEqual(box.notices.at(-1).kind, 'blocked');
});

test('a command that hangs fails in time and does not hold up the next block', async () => {
  let hang = false;
  /** @type {string[]} */
  const done = [];
  const { box, enforcer } = await setup({
    runTimeoutMs: 20,
    run: (/** @type {string} */ script) => {
      if (hang && script.includes('ee:01')) return new Promise(() => {});
      done.push(script);
      return undefined;
    },
  });
  hang = true;
  enforcer.consider(attack());
  enforcer.consider(attack('horizontal-scan', { device: mac(2) }));
  await enforcer.settled();
  assert.match(done.at(-1) || '', /ee:02/);
  assert.deepStrictEqual(
    box.notices.map((row) => row.kind),
    ['not-blocked', 'blocked'],
  );
});

test('a target that cannot be blocked still warns the owner', async () => {
  const { box, see } = await setup({
    macOf: (/** @type {string} */ id) => (id === 'x' ? null : id),
  });
  await see(attack('horizontal-scan', { device: 'x' }));
  await see(attack('tor-or-proxy', { data: { value: 'relay.example' } }));
  assert.deepStrictEqual(
    box.notices.map((row) => row.reason),
    ['no-mac', 'no-address'],
  );
});

test('stop turns automatic blocking off, and old attacks are not blocked after start', async () => {
  const { box, enforcer, see } = await setup();
  await see(attack('threat-intel-match', { data: { value: BAD } }));
  await enforcer.stop({ by });
  assert.deepStrictEqual(enforcer.pending(), []);
  await see(attack());
  assert.strictEqual(enforcer.active().length, 0);
  assert.strictEqual(box.notices.at(-1).reason, 'not-started');
  await enforcer.stop({ by });
  await enforcer.start();
  await enforcer.settled();
  assert.strictEqual(enforcer.active().length, 0);
});

test('an attack seen before start is blocked when blocking starts', async () => {
  /** @type {any[]} */
  const notices = [];
  const enforcer = createEnforcer({ onNotify: (/** @type {any} */ row) => void notices.push(row) });
  enforcer.consider(attack());
  await enforcer.settled();
  assert.strictEqual(notices[0].reason, 'not-started');
  await enforcer.start();
  await enforcer.settled();
  assert.strictEqual(enforcer.active().length, 1);
});

test('a broken notifier is recorded and never stops a block', async () => {
  for (const onNotify of [
    () => {
      throw new Error('no phone');
    },
    async () => {
      throw new Error('no phone');
    },
  ]) {
    const { enforcer, see } = await setup({ onNotify });
    await see(attack());
    await new Promise((resolve) => setImmediate(resolve));
    assert.strictEqual(enforcer.active()[0].status, 'active');
    assert.strictEqual(enforcer.audit().at(-1).event, 'notify-failed');
  }
});

test('a restart keeps blocks, undone targets, block lengths, and the pause', async () => {
  const first = await setup({ maxAutoDevices: 2 });
  await first.see(attack());
  first.box.now += 10 * MINUTE;
  await first.see(attack());
  const wrong = await first.see(attack('horizontal-scan', { device: mac(2) }));
  await first.enforcer.undo(wrong.id, { by });
  await first.see(attack('horizontal-scan', { device: mac(3) }));
  assert.strictEqual(first.enforcer.status().paused, true);
  const saved = JSON.parse(JSON.stringify(first.enforcer.checkpoint()));

  const second = await setup();
  await second.enforcer.stop({ by });
  second.box.now = first.box.now + MINUTE;
  second.enforcer.restore(saved);
  await second.enforcer.start();
  assert.match(second.box.scripts.at(-1) || '', /ee:01 timeout 3540s/);
  assert.strictEqual(second.enforcer.status().paused, true);
  assert.strictEqual(await second.see(attack('horizontal-scan', { device: mac(2) })), null);
  second.enforcer.resume({ by });
  second.box.now = second.enforcer.active()[0].expiresTs;
  await second.see(attack());
  assert.match(second.box.scripts.at(-1) || '', /timeout 86400s/);
});

test('a practice checkpoint never becomes real blocks', async () => {
  const practice = createEnforcer({ onNotify() {}, clock: () => 1_000_000 });
  await practice.start();
  practice.consider(attack());
  await practice.settled();
  const saved = practice.checkpoint();
  assert.strictEqual(saved.active.length, 1);
  const { enforcer } = await setup();
  await enforcer.stop({ by });
  enforcer.restore(saved);
  assert.deepStrictEqual(enforcer.active(), []);
});

test('memory stays bounded under a flood of targets', async () => {
  const { box, enforcer } = await setup({ maxPending: 4 });
  for (let i = 0; i < 200; i += 1) {
    enforcer.consider(attack('egress-flood', { data: { dstIp: `198.51.100.${i}` } }));
    if (i % 10 === 0) await enforcer.settled();
  }
  await enforcer.settled();
  for (const name of ['_pending', '_quiet', '_notified', '_strikes']) {
    assert.ok(enforcer[name].size <= 4, name);
  }
  assert.ok(enforcer._autos.length <= 10);
  assert.ok(box.scripts.length <= 10);
});

test('a suspicious device is slowed, not cut off, and never uses up room for blocks', async () => {
  const { box, enforcer, see } = await setup({ maxSlow: 2, maxActive: 1 });
  for (let i = 1; i <= 3; i += 1) await see(attack('fan-out', { device: mac(i) }));
  assert.strictEqual(enforcer.active().length, 2);
  assert.strictEqual(box.notices.at(-1).reason, 'too-many-active');
  assert.strictEqual(box.notices.at(-1).urgent, false);
  assert.match(box.notices[0].message, /^Slowed down: .* This may be harmless/);
  assert.strictEqual(enforcer.status().paused, false);
  await see(attack('horizontal-scan', { device: mac(1) }));
  assert.match(box.scripts.at(-1) || '', /isolated \{ aa:bb:cc:dd:ee:01/);
  box.now += 10 * MINUTE;
  enforcer.tick();
  assert.ok(box.notices.some((row) => /has its full speed again/.test(row.message)));
  await see(attack('fan-out', { device: mac(2) }));
  assert.match(box.scripts.at(-1) || '', /slowed .* timeout 600s/, 'no longer each time');
});

test('a detector that lost trust asks first until a person gives it back', async () => {
  const { box, enforcer, see } = await setup();
  enforcer.askFirst('horizontal-scan', { by: 'learner' });
  await see(attack());
  assert.strictEqual(box.notices[0].reason, 'not-automatic');
  assert.deepStrictEqual(enforcer.status().askFirst, ['horizontal-scan']);
  const saved = enforcer.checkpoint();
  const second = await setup();
  await second.enforcer.stop({ by });
  second.enforcer.restore(saved);
  assert.deepStrictEqual(second.enforcer.status().askFirst, ['horizontal-scan']);
  enforcer.allowAuto('horizontal-scan', { by });
  await enforcer.settled();
  assert.strictEqual(enforcer.active().length, 1);
  assert.throws(() => enforcer.askFirst('new-port', { by }), { code: 'DETECTOR_IS_UNKNOWN' });
  assert.throws(() => enforcer.allowAuto('fan-out', {}), { code: 'BY_IS_REQUIRED' });
});

test('sameNetwork writes each block to the bridge table too', async () => {
  const { box, enforcer, see } = await setup({ sameNetwork: true });
  const row = await see(attack());
  assert.match(box.scripts[0], /inet hubvik_enforce isolated .*\n.*bridge hubvik_enforce isolated/);
  await see(attack('fan-out'));
  assert.doesNotMatch(box.scripts.at(-1) || '', /bridge/);
  await enforcer.undo(row.id, { by });
  assert.match(box.scripts.at(-1) || '', /delete element bridge/);
  await enforcer.stop({ by });
  assert.match(box.scripts.at(-1) || '', /delete table bridge hubvik_enforce/);
});

test('the Wi-Fi list follows the blocks, and a failure is tried again', async () => {
  /** @type {string[]} */
  const calls = [];
  let fail = false;
  const wifi = (/** @type {string[]} */ args) => {
    if (fail) throw new Error('hostapd');
    calls.push(args.join(' '));
  };
  const { box, enforcer, see } = await setup({ wifi });
  await see(attack('egress-flood'));
  assert.deepStrictEqual(calls, [], 'only a device block takes it off the Wi-Fi');
  await see(attack());
  assert.deepStrictEqual(calls, [`deny_acl ADD_MAC ${CAM}`, `deauthenticate ${CAM}`]);
  fail = true;
  // Two different attacks, so this block lasts an hour.
  box.now += HOUR;
  enforcer.tick();
  await enforcer.settled();
  assert.strictEqual(enforcer.audit().at(-1).event, 'wifi-failed');
  assert.deepStrictEqual(enforcer.checkpoint().offWifi, [CAM]);
  fail = false;
  enforcer.tick();
  await enforcer.settled();
  assert.strictEqual(calls.at(-1), `deny_acl DEL_MAC ${CAM}`);
  assert.deepStrictEqual(enforcer.checkpoint().offWifi, []);
  await see(attack());
  await enforcer.stop({ by });
  assert.strictEqual(calls.at(-1), `deny_acl DEL_MAC ${CAM}`);
});

test('a device whose block ended while hubvik was down is put back on the Wi-Fi', async () => {
  /** @type {string[]} */
  const calls = [];
  const wifi = (/** @type {string[]} */ args) => void calls.push(args.join(' '));
  const first = await setup({ wifi });
  await first.see(attack());
  const saved = first.enforcer.checkpoint();
  const second = await setup({ wifi });
  await second.enforcer.stop({ by });
  second.box.now += HOUR;
  second.enforcer.restore(saved);
  calls.length = 0;
  await second.enforcer.start();
  await second.enforcer.settled();
  assert.deepStrictEqual(calls, [`deny_acl DEL_MAC ${CAM}`]);
});

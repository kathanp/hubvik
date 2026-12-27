'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createLearner } = require('../src/index.js');

const DAY = 86_400_000;
const HOUR = 3_600_000;
const MB = 1_000_000;
const CAM = 'cam-1';
const by = 'sam';

/** @param {string} code */
const coded = (code) => (/** @type {any} */ err) => err.code === code;

/**
 * @param {any} [opts]
 */
function setup(opts = {}) {
  const box = { now: 100 * DAY, notices: /** @type {any[]} */ ([]) };
  const learner = createLearner({
    clock: () => box.now,
    hourOf: (/** @type {number} */ ts) => new Date(ts).getUTCHours(),
    onUnusual: (/** @type {any} */ row) => void box.notices.push(row),
    nameOf: (/** @type {string} */ id) => (id === CAM ? 'Garage camera' : undefined),
    kindOf: (/** @type {string} */ id) => id.split('-')[0],
    ...opts,
  });
  const flow = (device = CAM, bytesOut = MB, dstIp = '203.0.113.1') =>
    learner.observe({ type: 'flow', direction: 'out', device, ts: box.now, dstIp, bytesOut });
  const look = (/** @type {string} */ device, /** @type {string} */ qname, value = '203.0.113.1') =>
    learner.observe({ type: 'dns', device, ts: box.now, qname, answers: [{ type: 'A', value }] });
  const days = (/** @type {number} */ count, /** @type {() => void} */ work) => {
    for (let i = 0; i < count; i += 1) {
      work();
      box.now += DAY;
    }
  };
  const audit = (/** @type {string} */ event, /** @type {any} */ more = {}) =>
    learner.onAudit({
      ts: box.now,
      event,
      id: 'b1',
      device: CAM,
      action: 'isolate-device',
      reasons: ['horizontal-scan'],
      by: null,
      dryRun: true,
      ...more,
    });
  return { box, learner, flow, look, days, audit };
}

test('far more data than on any recent day is reported once that day', () => {
  const { box, learner, flow, days } = setup();
  days(6, () => flow(CAM, 8 * MB));
  flow(CAM, 900 * MB);
  assert.deepStrictEqual(box.notices, [], 'six days are too few to judge');
  box.now += DAY;
  assert.deepStrictEqual(learner.habits(CAM), {
    device: CAM,
    ready: false,
    days: 6,
    usualBytes: 8 * MB,
    mostBytes: 8 * MB,
    todayBytes: 900 * MB,
    hours: [0],
  });
  flow(CAM, 16 * MB);
  assert.strictEqual(
    learner.habits(CAM).mostBytes,
    16 * MB,
    'one wild day counts as twice the most',
  );
  assert.strictEqual(learner.habits(CAM).ready, true);
  flow(CAM, 60 * MB);
  assert.deepStrictEqual(box.notices, [], '76 MB is under 5 times 16 MB');
  flow(CAM, 5 * MB);
  flow(CAM, 50 * MB);
  assert.strictEqual(box.notices.length, 1);
  assert.strictEqual(box.notices[0].reason, 'amount');
  assert.strictEqual(box.notices[0].urgent, false);
  assert.match(box.notices[0].message, /^Garage camera has already sent much more data today/);
});

test('small amounts are never unusual, and a normal month is silent', () => {
  const { box, flow, days } = setup();
  days(10, () => flow(CAM, 1000));
  flow(CAM, 9 * MB);
  assert.deepStrictEqual(box.notices, []);
  const month = setup();
  let size = 0;
  month.days(30, () => {
    size = (size + 37) % 100;
    for (const hour of [0, 6, 12, 18]) {
      month.box.now += hour === 0 ? 0 : 6 * HOUR;
      month.flow(CAM, (20 + size) * MB);
    }
    month.box.now -= 18 * HOUR;
  });
  assert.deepStrictEqual(month.box.notices, []);
});

test('activity at a new hour is reported after two weeks, not for a device that is always on', () => {
  const { box, learner, flow, days } = setup();
  days(14, () => flow());
  flow();
  box.now += 3 * HOUR;
  flow();
  flow();
  assert.deepStrictEqual(
    box.notices.map((row) => row.reason),
    ['hour'],
  );
  assert.deepStrictEqual(learner.habits(CAM).hours, [0, 3]);
  box.now += DAY;
  flow();
  assert.strictEqual(box.notices.length, 1, 'now the hour is known');

  const busy = setup();
  busy.days(15, () => {
    for (let hour = 0; hour < 13; hour += 1) {
      busy.flow();
      busy.box.now += HOUR;
    }
    busy.box.now -= 13 * HOUR;
  });
  busy.box.now += 20 * HOUR;
  busy.flow();
  assert.deepStrictEqual(busy.box.notices, []);
});

test('an attack does not teach habits, and late events change nothing', () => {
  const { box, learner, flow, days } = setup();
  days(7, () => flow(CAM, 10 * MB));
  flow(CAM, 40 * MB);
  learner.onAnomaly({ hardRule: true, device: CAM, detector: 'packet-flood', ts: box.now });
  assert.strictEqual(learner.habits(CAM).todayBytes, 0);
  flow(CAM, 900 * MB);
  assert.strictEqual(learner.habits(CAM).todayBytes, 0, 'nothing is learned for a day');
  assert.deepStrictEqual(box.notices, []);
  box.now += 2 * DAY;
  flow(CAM, 10 * MB);
  box.now -= 4 * DAY;
  flow(CAM, 900 * MB);
  assert.strictEqual(learner.habits(CAM).todayBytes, 10 * MB);
  for (const bytesOut of [-1, NaN, 'x', undefined, Infinity])
    flow(CAM, /** @type {any} */ (bytesOut));
  assert.strictEqual(learner.habits('nobody'), null);
});

test('one of three cameras that acts differently is found', () => {
  const { box, learner, flow, look, days } = setup();
  days(8, () => {
    for (const device of ['cam-1', 'cam-2', 'cam-3']) {
      look(device, 'api.maker.example');
      flow(device, device === 'cam-3' ? 90 * MB : 9 * MB);
    }
    look('cam-1', 'files.odd.example', '203.0.113.9');
    flow('cam-1', 1, '203.0.113.9');
    flow('cam-2', 1, '203.0.113.77');
    flow('plug-1', 900 * MB);
  });
  assert.deepStrictEqual(learner.twins(), [
    { kind: 'cam', device: 'cam-1', why: 'places', places: ['files.odd.example'], compared: 2 },
    { kind: 'cam', device: 'cam-3', why: 'amount', places: [], compared: 2 },
  ]);
  box.notices.length = 0;
  learner.tick();
  learner.tick();
  assert.strictEqual(box.notices.length, 2, 'once a day');
  assert.match(
    box.notices[0].message,
    /Garage camera contacts files\.odd\.example, and the other 2/,
  );
  assert.match(box.notices[1].message, /cam-3 sends much more data/);
});

test('two devices, or a name of its own for each, prove nothing', () => {
  const pair = setup();
  pair.days(8, () => {
    pair.look('cam-1', 'a.example');
    pair.flow('cam-1', 90 * MB);
    pair.flow('cam-2', 9 * MB);
  });
  assert.deepStrictEqual(pair.learner.twins(), []);

  const serial = setup();
  serial.days(8, () => {
    for (const device of ['cam-1', 'cam-2', 'cam-3']) {
      serial.look(device, `${device}.maker.example`);
      serial.flow(device);
    }
  });
  assert.deepStrictEqual(serial.learner.twins(), []);
  const none = setup({ kindOf: undefined });
  none.days(8, () => none.flow());
  none.learner.tick();
  assert.deepStrictEqual(none.learner.twins(), []);
});

test('the readiness report says when real blocking looks safe', () => {
  const { box, learner, flow, days, audit } = setup();
  const verdict = () => learner.readiness().verdict;
  assert.strictEqual(verdict(), 'not-started');
  days(3, () => flow());
  audit('started', { id: null, device: null });
  assert.strictEqual(verdict(), 'too-early');
  for (let day = 1; day < 20; day += 1) {
    learner.observe({ type: 'flow', direction: 'out', device: 'old', ts: day * DAY });
  }
  assert.strictEqual(learner.readiness().days, 0, 'old recordings are not practice');
  days(6, () => flow());
  box.now += 30 * DAY;
  assert.strictEqual(learner.readiness().days, 6, 'days without traffic do not count');
  flow();
  assert.strictEqual(verdict(), 'ready');
  assert.match(
    learner.readiness().message,
    /nothing would have been blocked.*does not show that a real attack/,
  );

  audit('applied');
  audit('applied', { id: 'b2', device: 'plug' });
  audit('applied', { id: 'b3', action: 'slow-device', reasons: ['fan-out'] });
  audit('applied', { id: 'b4', dryRun: false });
  assert.strictEqual(verdict(), 'answer-first');
  assert.deepStrictEqual(
    learner.unanswered().map((/** @type {any} */ row) => row.id),
    ['b4', 'b2', 'b1'],
  );
  learner.confirm('b2', { by });
  learner.deny('b1', { by });
  const report = learner.readiness();
  assert.strictEqual(report.verdict, 'mistakes');
  assert.deepStrictEqual(
    [report.blocks, report.right, report.wrong, report.unanswered, report.slowed],
    [2, 1, 1, 0, 1],
  );
  assert.match(
    report.message,
    /2 blocks would have happened\. You marked 1 as right and 1 as a mistake\. 1 mistake could happen again/,
  );

  box.now += DAY;
  audit('applied', { id: 'b5' });
  learner.deny('b5', { by });
  assert.deepStrictEqual(learner.askFirst(), ['horizontal-scan']);
  assert.strictEqual(verdict(), 'ready', 'a detector that asks first cannot repeat the mistake');
  assert.throws(() => learner.deny('nope', { by }), coded('BLOCK_NOT_FOUND'));
  assert.throws(() => learner.deny('b1', /** @type {any} */ ({})), coded('BY_IS_REQUIRED'));

  audit('started', { id: null, device: null, dryRun: false });
  box.now += DAY;
  flow();
  assert.strictEqual(learner.readiness().days, 7, 'real blocking is not practice');
});

test('a checkpoint keeps habits and practice, and devices stay bounded', () => {
  const first = setup();
  first.audit('started', { id: null, device: null });
  first.days(8, () => first.flow());
  const saved = JSON.parse(JSON.stringify(first.learner.checkpoint()));
  const second = setup();
  second.box.now = first.box.now;
  second.learner.restore(saved);
  assert.deepStrictEqual(second.learner.habits(CAM), first.learner.habits(CAM));
  assert.deepStrictEqual(second.learner.readiness(), first.learner.readiness());

  const small = setup({ maxDevices: 3 });
  for (let i = 0; i < 9; i += 1) small.flow(`cam-${i}`);
  assert.strictEqual(small.learner.checkpoint().habits.length, 3);
});

test('a broken listener, name, or hour does not stop learning', () => {
  const { learner, flow, days } = setup({
    onUnusual: () => {
      throw new Error('x');
    },
    nameOf: () => {
      throw new Error('x');
    },
    hourOf: () => 99,
  });
  days(8, () => flow(CAM, 10 * MB));
  flow(CAM, 900 * MB);
  assert.strictEqual(learner.habits(CAM).todayBytes, 900 * MB);
  for (const name of ['onUnusual', 'nameOf', 'kindOf', 'hourOf']) {
    assert.throws(() => createLearner({ [name]: 1 }), coded('OPTIONS_ARE_INVALID'));
  }
  for (const name of ['amountFactor', 'minBytes', 'readyDays']) {
    assert.throws(() => createLearner({ [name]: 0 }), coded('OPTIONS_ARE_INVALID'));
  }
});

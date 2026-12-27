'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { readdirSync } = require('node:fs');
const { join } = require('node:path');
const { createLearner } = require('../src/index.js');
const { KINDS, Clues } = require('../src/clues.js');

const DAY = 86_400_000;
const MB = 1_000_000;
const MINUTE = 60_000;
const CAM = 'cam-1';
const by = 'sam';

/**
 * @param {any} [opts]
 */
function setup(opts = {}) {
  const box = {
    now: 100 * DAY,
    notices: /** @type {any[]} */ ([]),
    asked: /** @type {string[]} */ ([]),
  };
  const learner = createLearner({
    clock: () => box.now,
    hourOf: () => 12,
    nameOf: () => 'Garage camera',
    onUnusual: (/** @type {any} */ row) => void box.notices.push(row),
    onAskFirst: (/** @type {string} */ id) => void box.asked.push(id),
    ...opts,
  });
  const know = (/** @type {string} */ device) =>
    learner.observe({
      type: 'flow',
      direction: 'out',
      device,
      ts: box.now - 7 * DAY,
      dstIp: '203.0.113.1',
    });
  know(CAM);
  /** Signs come at least 10 minutes apart. */
  const sign = (/** @type {string} */ detector, device = CAM) => {
    box.now += 10 * MINUTE;
    learner.onAnomaly({ device, detector, ts: box.now });
  };
  let id = 0;
  const mistake = (device = CAM, detector = 'horizontal-scan') => {
    id += 1;
    const row = { ts: box.now, id: `b${id}`, device, action: 'isolate-device', by: null };
    learner.onAudit({ ...row, event: 'applied', reasons: [detector], dryRun: true });
    learner.deny(`b${id}`, { by });
  };
  return { box, learner, know, sign, mistake };
}

test('three different small signs on one day are reported once', () => {
  const { box, learner, sign } = setup();
  sign('new-destination');
  sign('new-country');
  sign('new-asn');
  sign('volume-spike');
  assert.deepStrictEqual(box.notices, [], 'signs with one cause count once');
  assert.strictEqual(learner.clues(CAM).several, false);
  sign('new-beacon');
  sign('dga');
  assert.strictEqual(box.notices.length, 1);
  const [row] = box.notices;
  assert.strictEqual(row.reason, 'several');
  assert.strictEqual(row.urgent, false);
  assert.match(row.message, /^Garage camera shows 3 different small signs on one day: /);
  assert.strictEqual(learner.clues(CAM).several, true);
  assert.strictEqual(learner.clues(CAM).signs.length, 4);
  box.now += DAY;
  assert.deepStrictEqual(learner.clues(CAM), { device: CAM, signs: [], several: false });
  for (const detector of ['volume-spike', 'dga', 'new-beacon']) sign(detector);
  assert.strictEqual(box.notices.length, 2, 'a new day can report again');
});

test('one visit to a new place is one sign, and a new device has none', () => {
  const { box, learner, sign } = setup();
  const visit = (/** @type {string} */ device) => {
    for (const detector of ['new-destination', 'new-port', 'wrong-time', 'volume-spike']) {
      learner.onAnomaly({ device, detector, ts: box.now });
    }
  };
  visit(CAM);
  assert.strictEqual(learner.clues(CAM).signs.length, 1);
  learner.observe({
    type: 'flow',
    direction: 'out',
    device: 'new-1',
    ts: box.now,
    dstIp: '203.0.113.1',
  });
  for (const detector of ['volume-spike', 'dga', 'new-beacon']) sign(detector, 'new-1');
  assert.deepStrictEqual(learner.clues('new-1').signs, []);
  assert.deepStrictEqual(box.notices, []);
});

test('signs spread over days or devices, shadow rows, and unknown ids are silent', () => {
  const { box, learner, know, sign } = setup();
  for (const id of ['other-0', 'other-1', 'other-2', 'x', 'y']) know(id);
  for (const detector of ['volume-spike', 'dga', 'new-beacon', 'wrong-time', 'new-port']) {
    sign(detector);
    box.now += DAY / 2;
  }
  for (const [i, detector] of ['volume-spike', 'dga', 'new-beacon'].entries()) {
    sign(detector, `other-${i}`);
    learner.onAnomaly({ device: 'x', detector, shadow: true });
  }
  for (const detector of ['clock-jump', 'constructor', undefined, 7]) {
    learner.onAnomaly({ device: 'y', detector });
  }
  learner.onAnomaly({ device: '__proto__', detector: 'dga' });
  assert.deepStrictEqual(box.notices, []);
  assert.deepStrictEqual(learner.clues('x').signs, []);
});

test('what the learner itself notices is a sign too', () => {
  const { box, learner, sign } = setup();
  const flow = (/** @type {number} */ bytesOut) =>
    learner.observe({ type: 'flow', direction: 'out', device: CAM, ts: box.now, bytesOut });
  for (let day = 0; day < 8; day += 1) {
    flow(8 * MB);
    box.now += DAY;
  }
  sign('dga');
  sign('new-beacon');
  box.now += 10 * MINUTE;
  flow(500 * MB);
  assert.deepStrictEqual(
    box.notices.map((row) => row.reason),
    ['amount', 'several'],
  );
});

test('every listed sign is a detector of core or a reason of the learner, listed once', () => {
  const dir = join(__dirname, '../../packages/core/src/detectors');
  const known = new Set(readdirSync(dir).map((name) => name.replace(/\.js$/, '')));
  for (const reason of ['amount', 'growth', 'hour', 'twin']) known.add(reason);
  const ids = Object.values(KINDS).flat();
  assert.deepStrictEqual(
    ids.filter((id) => !known.has(id)),
    [],
  );
  assert.strictEqual(new Set(ids).size, ids.length);
});

test('signs stay bounded', () => {
  const clues = new Clues(10);
  for (let i = 0; i < 50; i += 1) clues.add(`d${i}`, 'dga', 1);
  assert.strictEqual(clues.devices.size, 10);
});

test('slow growth is reported at most once a week, a steady device never', () => {
  const { box, learner } = setup();
  const flow = (/** @type {string} */ device, /** @type {number} */ bytesOut) =>
    learner.observe({ type: 'flow', direction: 'out', device, ts: box.now, bytesOut });
  for (let day = 0; day < 40; day += 1) {
    flow('steady-1', (18 + (day % 4)) * MB);
    flow('small-1', Math.round(1000 * 1.2 ** Math.min(day, 40)));
    flow(CAM, Math.round(5 * MB * 1.2 ** Math.min(day, 20)));
    box.now += DAY;
  }
  const rows = box.notices.filter((row) => row.reason === 'growth');
  assert.ok(rows.length >= 1 && rows.length <= 3, `${rows.length}`);
  assert.ok(rows.every((row) => row.device === CAM));
  assert.ok(rows.every((row, i) => i === 0 || row.ts - rows[i - 1].ts >= 7 * DAY));
  assert.match(rows[0].message, /^Garage camera slowly sends more and more/);
  assert.strictEqual(
    box.notices.some((row) => row.reason === 'amount'),
    false,
    'no single day looked unusual',
  );
});

test('the mistakes of one device do not take a detector away from the others', () => {
  const pairs = /** @type {string[]} */ ([]);
  const onAskFirstFor = (/** @type {string} */ id, /** @type {string} */ device) =>
    void pairs.push(`${id} ${device}`);
  const { box, learner, mistake } = setup({ onAskFirstFor });
  mistake();
  assert.deepStrictEqual(pairs, []);
  box.now += DAY;
  mistake();
  mistake();
  assert.deepStrictEqual(pairs, [`horizontal-scan ${CAM}`]);
  assert.deepStrictEqual(learner.askFirstFor(), [{ detector: 'horizontal-scan', device: CAM }]);
  assert.deepStrictEqual(box.asked, []);
  assert.deepStrictEqual(learner.askFirst(), []);
  mistake('cam|2');
  assert.deepStrictEqual(box.asked, ['horizontal-scan'], 'two devices: now it is the detector');

  const plain = setup();
  plain.mistake();
  plain.box.now += DAY;
  plain.mistake();
  assert.deepStrictEqual(plain.box.asked, ['horizontal-scan'], 'without it, as before');
  assert.deepStrictEqual(plain.learner.askFirstFor(), []);
});

test('a mistake that asks first for its device is no longer open, also after a restart', () => {
  const onAskFirstFor = () => {};
  const { box, learner, mistake } = setup({ onAskFirstFor });
  learner.onAudit({ ts: box.now, event: 'started', id: null, dryRun: true });
  for (let day = 0; day < 7; day += 1) {
    learner.observe({ type: 'flow', direction: 'out', device: CAM, ts: box.now });
    box.now += DAY;
  }
  mistake();
  assert.strictEqual(learner.readiness().verdict, 'mistakes');
  mistake();
  assert.strictEqual(learner.readiness().verdict, 'ready');
  const next = setup({ onAskFirstFor });
  next.box.now = box.now;
  next.learner.restore(JSON.parse(JSON.stringify(learner.checkpoint())));
  assert.strictEqual(next.learner.readiness().verdict, 'ready');
  assert.throws(() => setup({ onAskFirstFor: 'yes' }), { code: 'OPTIONS_ARE_INVALID' });
});

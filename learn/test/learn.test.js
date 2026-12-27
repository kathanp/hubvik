'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createLearner } = require('../src/index.js');

const DAY = 86_400_000;
const CAM = 'cam';
const by = 'sam';

/**
 * @param {any} [opts]
 */
function setup(opts = {}) {
  const box = { now: 100 * DAY, asked: /** @type {string[]} */ ([]), id: 0 };
  const learner = createLearner({
    clock: () => box.now,
    hourOf: (/** @type {number} */ ts) => new Date(ts).getUTCHours(),
    onAskFirst: (/** @type {string} */ id) => void box.asked.push(id),
    ...opts,
  });
  const audit = (/** @type {string} */ event, /** @type {any} */ more = {}) =>
    learner.onAudit({
      ts: box.now,
      event,
      id: 'b1',
      device: CAM,
      action: 'isolate-device',
      reasons: ['horizontal-scan'],
      by: null,
      ...more,
    });
  const visit = (/** @type {string} */ dstIp, /** @type {any} */ more = {}) =>
    learner.observe({ type: 'flow', direction: 'out', device: CAM, ts: box.now, dstIp, ...more });
  const score = (id = 'horizontal-scan') =>
    learner.scores().find((/** @type {any} */ row) => row.detector === id);
  return { box, learner, audit, visit, score };
}

/** @param {string} code */
const coded = (code) => (/** @type {any} */ err) => err.code === code;

test('an undone block counts as wrong, a confirmed one as right, silence as neither', () => {
  const { box, learner, audit, score } = setup();
  audit('applied', { id: 'b1' });
  assert.deepStrictEqual(score(), {
    detector: 'horizontal-scan',
    right: 0,
    wrong: 0,
    unanswered: 1,
    trust: 0.5,
    askFirst: false,
  });
  learner.confirm('b1', { by });
  assert.strictEqual(score()?.right, 1);
  audit('undone', { by });
  assert.deepStrictEqual([score()?.right, score()?.wrong], [0, 1], 'the last answer counts');
  box.now += DAY;
  audit('applied', { id: 'b2', by });
  assert.deepStrictEqual([score()?.right, score()?.wrong], [1, 1]);
  assert.throws(() => learner.confirm('nope', { by }), coded('BLOCK_NOT_FOUND'));
  assert.throws(() => learner.confirm('b2', /** @type {any} */ ({})), coded('BY_IS_REQUIRED'));
});

test('a detector that is wrong too often is reported once', () => {
  const { box, learner, audit } = setup();
  audit('undone', { by });
  audit('undone', { by, id: 'b2' });
  assert.deepStrictEqual(box.asked, [], 'one device has one vote a day');
  audit('undone', { by, device: 'plug' });
  assert.deepStrictEqual(box.asked, ['horizontal-scan']);
  audit('rejected', { by, device: 'tv' });
  assert.deepStrictEqual(box.asked, ['horizontal-scan']);
  assert.deepStrictEqual(learner.askFirst(), ['horizontal-scan']);
});

test('a few mistakes among many right answers change nothing', () => {
  const { box, audit, score } = setup();
  for (let i = 0; i < 20; i += 1) audit('applied', { by, id: `r${i}`, device: `d${i}` });
  audit('undone', { by, device: 'x' });
  audit('undone', { by, device: 'y' });
  assert.deepStrictEqual(box.asked, []);
  assert.ok((score()?.trust || 0) > 0.8);
});

test('every detector behind a block shares the answer, and slowing down has none', () => {
  const { learner, audit } = setup();
  audit('undone', { by, reasons: ['egress-flood', 'tor-or-proxy'] });
  audit('undone', { by, reasons: ['fan-out'], action: 'slow-device' });
  assert.deepStrictEqual(
    learner.scores().map((/** @type {any} */ row) => row.detector),
    ['egress-flood', 'tor-or-proxy'],
  );
});

test('places need several days, and use the name from DNS', () => {
  const { box, learner, visit } = setup();
  for (let day = 0; day < 8; day += 1) {
    learner.observe({
      type: 'dns',
      device: CAM,
      ts: box.now,
      qname: 'API.Maker.example.',
      answers: [{ type: 'A', value: `203.0.113.${day}` }],
    });
    visit(`203.0.113.${day}`);
    visit(`203.0.113.${day}`);
    if (day < 2) visit('198.51.100.9');
    if (day === 5) assert.strictEqual(learner.places(CAM).why, 'still-learning');
    box.now += DAY;
  }
  assert.deepStrictEqual(learner.places(CAM), {
    device: CAM,
    ready: true,
    why: '',
    places: ['api.maker.example'],
    ignored: ['198.51.100.9'],
  });
  assert.strictEqual(learner.places('other'), null);
  assert.deepStrictEqual(learner.devices(), [CAM]);
});

test("an attacker's server does not become a normal place", () => {
  const { box, learner, visit } = setup();
  const attack = { device: CAM, detector: 'horizontal-scan', hardRule: true };
  for (let day = 0; day < 12; day += 1) {
    visit('203.0.113.1');
    if (day >= 6) {
      visit('198.51.100.66');
      learner.onAnomaly({ ...attack, ts: box.now });
    }
    box.now += DAY;
  }
  const during = learner.places(CAM);
  assert.deepStrictEqual(during.places, ['203.0.113.1']);
  assert.ok(!during.ignored.includes('198.51.100.66'));
  learner.onAnomaly({ ...attack, ts: box.now });
  assert.strictEqual(learner.places(CAM).why, 'attacked-recently');
});

test('soft, shadow, and bogon anomalies do not reset learning', () => {
  const { box, learner, visit } = setup();
  visit('203.0.113.1');
  for (const more of [
    { hardRule: false },
    { hardRule: true, shadow: true },
    { hardRule: true, detector: 'bogon-destination' },
  ]) {
    learner.onAnomaly({ device: CAM, detector: 'x', ts: box.now, ...more });
  }
  assert.deepStrictEqual(learner.places(CAM).ignored, ['203.0.113.1']);
});

test('a scan cannot push real places out, and every cap holds', () => {
  const { box, learner, visit, audit } = setup({ maxPlaces: 4, maxDevices: 3 });
  for (let day = 0; day < 8; day += 1) {
    visit('203.0.113.1');
    for (let i = 0; i < 20; i += 1) visit(`198.51.100.${i}`);
    box.now += DAY;
  }
  const row = learner.places(CAM);
  assert.ok(row.places.includes('203.0.113.1'));
  assert.strictEqual(row.why, 'too-many-places');
  for (let i = 0; i < 10; i += 1) visit('203.0.113.1', { device: `d${i}` });
  assert.strictEqual(learner.devices().length, 3);
  for (let i = 0; i < 5000; i += 1) audit('applied', { by, id: `n${i}`, device: `n${i}` });
  assert.ok(learner._trust.blocks.size <= 1000);
  assert.ok(learner._trust.votes.size <= 4096);
  for (let i = 0; i < 1100; i += 1) {
    const answers = [{ type: 'A', value: `10.0.${i >> 8}.${i & 255}` }];
    learner.observe({ type: 'dns', device: CAM, ts: box.now, qname: 'a.example', answers });
  }
  assert.ok((learner._places.devices.get(CAM)?.names.size || 0) <= 1024);
});

test('odd input is ignored', () => {
  const { learner, visit } = setup();
  for (const event of [
    null,
    {},
    { type: 'flow', device: '__proto__', direction: 'out', dstIp: '1.2.3.4' },
    { type: 'dns', device: CAM, qname: 'bad name', answers: [] },
    { type: 'dns', device: CAM, qname: 5 },
  ]) {
    learner.observe(event);
  }
  visit('not-an-ip');
  visit('203.0.113.1', { direction: 'in' });
  learner.onAudit(null);
  learner.onAudit({ event: 'undone', id: 'a', device: CAM });
  learner.onAnomaly(null);
  assert.deepStrictEqual(learner.devices(), []);
  assert.deepStrictEqual(learner.scores(), []);
});

test('a checkpoint keeps what was learned, and a bad one is refused whole', () => {
  const first = setup();
  for (let day = 0; day < 8; day += 1) {
    first.visit('203.0.113.1');
    first.box.now += DAY;
  }
  first.audit('applied');
  first.audit('undone', { by });
  first.audit('undone', { by, device: 'plug' });
  const saved = JSON.parse(JSON.stringify(first.learner.checkpoint()));
  const second = setup();
  second.box.now = first.box.now;
  second.learner.restore(saved);
  assert.deepStrictEqual(second.learner.places(CAM), first.learner.places(CAM));
  assert.deepStrictEqual(second.learner.scores(), first.learner.scores());
  assert.deepStrictEqual(second.box.asked, ['horizontal-scan'], 'the enforcer hears it again');
  second.learner.confirm('b1', { by });
  assert.strictEqual(second.score()?.right, 1);

  const bad = [
    null,
    { ...saved, v: 2 },
    { ...saved, blocks: 'x' },
    { ...saved, blocks: [['a', CAM, [], 1, false, null]] },
    { ...saved, blocks: [['a', CAM, ['x'], 1, false, 'yes']] },
    { ...saved, blocks: [['a', CAM, ['x'], 1]] },
    { ...saved, habits: 'x' },
    { ...saved, habits: [[CAM, [1.5], 1, 1, 1, new Array(24).fill(0)]] },
    { ...saved, habits: [[CAM, [1], 0, 1, 1, new Array(24).fill(0)]] },
    { ...saved, habits: [[CAM, [1], 1, 1, 1, [0]]] },
    { ...saved, practice: [1, 2, 3] },
    { ...saved, practice: ['x', 1, 1, 1] },
    { ...saved, practice: [1, -2, 1, 1] },
    { ...saved, votes: [['a', 1]] },
    { ...saved, counts: [['a', -1, 0, 0]] },
    {
      ...saved,
      counts: [
        ['a', 1, 0, 0],
        ['a', 1, 0, 0],
      ],
    },
    { ...saved, counts: [['__proto__', 1, 0, 0]] },
    { ...saved, devices: [[CAM, 1, 1, false, [['p', 1.5, 1, 1]]]] },
    { ...saved, devices: [[CAM, 1, null, false, []]] },
  ];
  const before = JSON.stringify(second.learner.checkpoint());
  for (const data of bad) {
    assert.throws(() => second.learner.restore(data), coded('CHECKPOINT_IS_INVALID'));
  }
  assert.strictEqual(JSON.stringify(second.learner.checkpoint()), before);
});

test('bad options are refused, and the ESM entry matches', async () => {
  for (const opts of [
    null,
    { clock: 1 },
    { onAskFirst: 'x' },
    { minWrong: 0 },
    { maxWrongShare: 0 },
    { maxWrongShare: 2 },
    { minDays: 1.5 },
  ]) {
    assert.throws(() => createLearner(opts), coded('OPTIONS_ARE_INVALID'));
  }
  const esm = await import('../src/index.mjs');
  assert.strictEqual(esm.createLearner, createLearner);
});

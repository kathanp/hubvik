'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createOwner } = require('../src/index.js');
const { firstSteps, stories } = require('../src/first.js');
const { adviceFor, FIRST } = require('../src/advice.js');
const { PLAYBOOK } = require('../../enforce/src/index.js');

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

/** @param {any} [more] */
const view = (more = {}) => ({
  status: { dryRun: false, paused: false },
  active: [],
  pending: [],
  notices: [],
  problems: [],
  unanswered: [],
  waiting: [],
  clues: [],
  name: (/** @type {string} */ id) => id.toUpperCase(),
  now: 100 * HOUR,
  ...more,
});
const texts = (/** @type {any} */ more) => firstSteps(view(more)).map((row) => row.text);

test('a quiet home needs nothing', () => {
  assert.deepStrictEqual(firstSteps(view()), []);
  const slow = { action: 'slow-device', device: 'tv', approvedTs: 1 };
  assert.deepStrictEqual(texts({ active: [slow] }), [], 'slowing down can be harmless');
});

test('the most important step comes first, one for each device, three at most', () => {
  const now = 100 * HOUR;
  const all = {
    status: { dryRun: false, paused: true },
    notices: [{ kind: 'check-failed', ts: now - MINUTE }],
    problems: [{ name: 'phone', ts: now - HOUR, error: 'x' }],
    active: [{ action: 'isolate-device', device: 'cam', approvedTs: 1, touched: ['nas'] }],
  };
  assert.deepStrictEqual(
    texts(all).map((row) => row.split('.')[0]),
    ['Check the gateway', 'Look at your network', 'Repair your alerts'],
  );
  const rows = {
    active: [
      { action: 'block-destination', device: 'tv', approvedTs: 9, touched: [] },
      { action: 'isolate-device', device: 'cam', approvedTs: 1, touched: ['nas', 'pc', 'tab'] },
    ],
    clues: [{ device: 'cam', signs: ['a', 'b', 'c'] }],
    waiting: [
      { device: 'new', like: null, refused: false },
      { device: 'fake', like: 'cam', refused: false },
      { device: 'no', like: 'cam', refused: true },
    ],
  };
  assert.deepStrictEqual(texts(rows), [
    'Look at CAM. hubvik blocked it. Then check NAS and 2 more, which it contacted.',
    'Look at TV. hubvik blocked it.',
    'Decide about FAKE. It looks like a blocked device in disguise.',
  ]);
  assert.deepStrictEqual(
    texts({ ...rows, active: [], waiting: [], unanswered: [{ device: 'cam' }] }),
    ['Look at CAM. It shows 3 small signs on one day.'],
  );
});

test('old problems, and a check that works again, are not a step', () => {
  const now = 100 * HOUR;
  const failed = { kind: 'check-failed', ts: now - 2 * MINUTE };
  assert.deepStrictEqual(texts({ notices: [{ kind: 'repaired', ts: now - MINUTE }, failed] }), []);
  assert.deepStrictEqual(texts({ notices: [{ ...failed, ts: now - HOUR }] }), []);
  assert.deepStrictEqual(texts({ problems: [{ name: 'phone', ts: now - 25 * HOUR }] }), []);
});

test('messages about one device that come close together are one story', () => {
  const row = (
    /** @type {number} */ minute,
    /** @type {string | null} */ device,
    urgent = false,
  ) => ({
    ts: minute * MINUTE,
    device,
    urgent,
    message: `${device} ${minute}`,
  });
  const list = [row(95, 'cam'), row(90, 'tv'), row(80, 'cam', true), row(60, 'cam'), row(5, 'cam')];
  assert.deepStrictEqual(
    stories(list).map(({ head, rest }) => [head.message, rest.map((item) => item.message)]),
    [
      ['cam 80', ['cam 95', 'cam 60']],
      ['tv 90', []],
      ['cam 5', []],
    ],
  );
  assert.strictEqual(stories([row(2, null), row(1, null)]).length, 2);
});

test('there is advice for every kind of block', () => {
  for (const [detector, { action }] of Object.entries(PLAYBOOK)) {
    const rows = adviceFor({ action, detector });
    assert.ok(rows.length >= 2 && rows.every((text) => text.endsWith('.')), detector);
    if (action === 'isolate-device') {
      assert.match(adviceFor({ action: 'slow-device', detector, watch: true })[0], /has ended/);
    }
  }
  for (const id of Object.keys(FIRST)) assert.ok(Object.hasOwn(PLAYBOOK, id), id);
  assert.ok(adviceFor({ action: 'isolate-device', detector: 'constructor' }).length === 4);
});

/** @param {any} [opts] */
function joining(opts = {}) {
  const box = { now: 1_000 * HOUR, hour: 12, sent: /** @type {any[]} */ ([]) };
  const make = () =>
    createOwner({
      password: 'a long password',
      clock: () => box.now,
      hourOf: () => box.hour,
      joinMs: 10 * MINUTE,
      channels: [{ name: 'phone', send: async (row) => void box.sent.push(row) }],
      ...opts,
    });
  const owner = make();
  const say = (/** @type {string} */ message, device = 'cam', urgent = false) =>
    owner.notify({ ts: box.now, kind: 'x', urgent, message, device });
  return { box, owner, make, say };
}

test('calm messages about one device arrive as one, urgent ones never wait', async () => {
  const { box, owner, say } = joining();
  say('one');
  say('two');
  say('attack', 'cam', true);
  say('three');
  say('other', 'tv');
  await owner.settled();
  assert.deepStrictEqual(box.sent.map((row) => row.message).sort(), ['attack', 'one', 'other']);
  assert.strictEqual(owner.notices().length, 5, 'the screen shows all of them at once');
  owner.tick();
  box.now += 10 * MINUTE;
  owner.tick();
  await owner.settled();
  assert.strictEqual(box.sent.length, 4);
  assert.strictEqual(box.sent[3].message, '2 more messages about cam.\n- two\n- three');
  say('four');
  await owner.settled();
  assert.strictEqual(box.sent.at(-1).message, 'four', 'then it starts again');
});

test('joined messages respect quiet hours, survive a restart, and stay bounded', async () => {
  const { box, owner, make, say } = joining({ quiet: { from: 22, to: 7 } });
  say('one');
  say('two');
  const next = make();
  next.restore(JSON.parse(JSON.stringify(owner.checkpoint())));
  next.tick();
  await next.settled();
  assert.match(box.sent.at(-1).message, /- two$/);

  box.hour = 23;
  box.now += 10 * MINUTE;
  owner.tick();
  await owner.settled();
  const before = box.sent.length;
  box.hour = 8;
  owner.tick();
  await owner.settled();
  assert.strictEqual(box.sent.length, before + 1);

  for (let i = 0; i < 100; i += 1) {
    say('a', `d${i}`);
    say('b', `d${i}`);
  }
  for (let i = 0; i < 100; i += 1) say(`c${i}`, 'd99');
  box.now += 10 * MINUTE;
  owner.tick();
  await owner.settled();
  const big = box.sent.find((row) => row.message.includes('about d99'));
  assert.match(big.message, /^50 more messages/);
  for (const joinMs of [-1, 1.5, HOUR + 1, '5']) {
    assert.throws(() => joining({ joinMs }), TypeError);
  }
});

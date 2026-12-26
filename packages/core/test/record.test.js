'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createEngine, createShardedEngine, HubvikError, verifyRecord } = require('../src/index.js');

/**
 * @param {import('../src/index.js').Engine} engine
 * @param {string} id
 * @param {string} severity
 */
function once(engine, id, severity) {
  engine.use({
    id,
    version: 1,
    requires: ['T0'],
    hardRule: true,
    defaults: { severity },
    createState() {
      return { done: false };
    },
    /** @param {{ done: boolean }} state */
    exportState(state) {
      return { done: state.done };
    },
    /**
     * @param {{ done: boolean }} state
     * @param {{ done: boolean }} raw
     */
    importState(state, raw) {
      state.done = raw.done;
    },
    /**
     * @param {{ done: boolean }} state
     * @param {any} ev
     */
    check(state, ev) {
      if (state.done) return null;
      state.done = true;
      const level = ev.device === 'lock' ? 'high' : severity;
      return {
        severity: level,
        confidence: 0.8,
        ts: ev.ts,
        actual: `talked to ${ev.dst}`,
        expected: 'a known host',
        data: { dst: ev.dst },
      };
    },
  });
}

test('the host names a device and a household group without assigning a class', () => {
  const engine = createEngine({ learnMs: 7 * 24 * 3600e3, tiers: ['T0'] });
  engine.setDisplayName('cam', 'Hall camera');
  engine.setHouseholdGroup('cam', 'Hall');
  engine.setPeerGroup('cam', 'cameras');
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  const house = engine.house(1_000);
  assert.strictEqual(house.devices[0].name, 'Hall camera');
  assert.strictEqual(house.devices[0].group, 'Hall');
  assert.strictEqual(house.devices[0].class, null);
  const card = engine.device('cam', 1_000);
  assert.strictEqual(card.name, 'Hall camera');
  assert.strictEqual(card.group, 'Hall');
  assert.strictEqual(card.assigned, null);
  const grouped = engine.group('Hall', 1_000);
  assert.strictEqual(grouped.devices.length, 1);
  assert.strictEqual(grouped.devices[0].device, 'cam');
  assert.deepStrictEqual(engine.group('Kitchen', 1_000).devices, []);
  engine.setDisplayName('cam', null);
  engine.setHouseholdGroup('cam', null);
  assert.strictEqual(engine.house(1_000).devices[0].name, null);
  assert.strictEqual(engine.house(1_000).devices[0].group, null);
});

test('timeline and attention survive checkpoint restore, including a wave', () => {
  const opts = { learnMs: 7 * 24 * 3600e3, incidentWindowMs: 10_000, tiers: ['T0'] };
  const engine = createEngine(opts);
  once(engine, 'rank-demo', 'low');
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  engine.feed({ device: 'lock', dst: 'b.example', bytes: 10, ts: 2_000 });
  engine.feed({ device: 'bell', dst: 'c.example', bytes: 10, ts: 3_000 });
  const beforeAttention = engine.attention(3_000);
  const beforeTimeline = engine.timeline(0);
  assert.ok(beforeTimeline.events.some((row) => row.kind === 'wave-started'));
  const saved = engine.checkpoint({ createdAt: 1 });
  const restored = createEngine(opts);
  once(restored, 'rank-demo', 'low');
  restored.restore(saved);
  assert.deepStrictEqual(
    restored.attention(3_000).items.map((row) => row.device),
    ['lock', 'bell', 'cam'],
  );
  assert.strictEqual(
    restored.attention(3_000).items[0].severity,
    beforeAttention.items[0].severity,
  );
  assert.ok(
    restored
      .timeline(0)
      .events.some((row) => row.kind === 'wave-started' && row.detector === 'rank-demo'),
  );
  assert.ok(
    restored.timeline(0).events.some((row) => row.kind === 'device-seen' && row.device === 'cam'),
  );
});

test('an acknowledged incident leaves attention and stays acknowledged after restore', () => {
  const opts = { learnMs: 7 * 24 * 3600e3, incidentWindowMs: 10_000, tiers: ['T0'] };
  const engine = createEngine(opts);
  once(engine, 'rank-demo', 'high');
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  const incident = engine.attention(1_000).items[0].incident;
  engine.acknowledge(incident);
  assert.strictEqual(engine.attention(1_000).items.length, 0);
  assert.ok(
    engine
      .timeline(0)
      .events.some((row) => row.kind === 'incident-opened' && row.acknowledged === true),
  );
  const saved = engine.checkpoint({ createdAt: 1 });
  const restored = createEngine(opts);
  once(restored, 'rank-demo', 'high');
  restored.restore(saved);
  assert.strictEqual(restored.attention(1_000).items.length, 0);
  assert.ok(
    restored
      .timeline(0)
      .events.some((row) => row.kind === 'incident-opened' && row.acknowledged === true),
  );
});

test('changes with no sinceTs uses the stored mark', () => {
  const engine = createEngine({ learnMs: 7 * 24 * 3600e3, tiers: ['T0'] });
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_500 });
  engine.mark();
  engine.feed({ device: 'lock', dst: 'b.example', bytes: 10, ts: 2_000 });
  const changes = engine.changes();
  assert.deepStrictEqual(changes.devicesFirstSeen, ['lock']);
  assert.match(engine.sinceMark().text, /1 device first seen/);
  const saved = engine.checkpoint({ createdAt: 1 });
  const restored = createEngine({ learnMs: 7 * 24 * 3600e3, tiers: ['T0'] });
  restored.restore(saved);
  assert.deepStrictEqual(restored.changes().devicesFirstSeen, ['lock']);
});

test('record, exportRecord, and verifyRecord describe the household without a detection rate', () => {
  const engine = createEngine({ learnMs: 7 * 24 * 3600e3, classSuggest: true, tiers: ['T0'] });
  engine.setDisplayName('cam', 'Hall camera');
  engine.setHouseholdGroup('cam', 'Hall');
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  engine.mark();
  const rec = engine.record(1_000);
  assert.strictEqual(rec.devices[0].name, 'Hall camera');
  assert.deepStrictEqual(rec.groups, ['Hall']);
  assert.strictEqual(rec.mark, 1_000);
  const signed = engine.exportRecord({ key: 'lab-key', now: 1_000 });
  assert.strictEqual(verifyRecord(signed, 'lab-key'), true);
  assert.strictEqual(verifyRecord(signed, 'other-key'), false);
  assert.strictEqual(verifyRecord({ ...signed, detectionRate: 1 }, 'lab-key'), false);
  const card = engine.device('cam', 1_000);
  assert.ok(Array.isArray(card.destinations));
  assert.strictEqual(card.assigned, null);
});

test('forget drops the name, group, household events, and acknowledgement', () => {
  const engine = createEngine({
    learnMs: 7 * 24 * 3600e3,
    incidentWindowMs: 10_000,
    tiers: ['T0'],
  });
  once(engine, 'rank-demo', 'high');
  engine.setDisplayName('cam', 'Hall camera');
  engine.setHouseholdGroup('cam', 'Hall');
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  engine.acknowledge(engine.attention(1_000).items[0].incident);
  engine.forget('cam');
  assert.strictEqual(engine.house(1_000).devices.length, 0);
  assert.strictEqual(
    engine.timeline(0).events.some((row) => row.device === 'cam'),
    false,
  );
});

test('the household event log stops at householdCap', () => {
  const engine = createEngine({ learnMs: 7 * 24 * 3600e3, householdCap: 1, tiers: ['T0'] });
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  engine.feed({ device: 'lock', dst: 'b.example', bytes: 10, ts: 2_000 });
  const events = engine.timeline(0).events.filter((row) => row.kind === 'device-seen');
  assert.strictEqual(events.length, 1);
  assert.strictEqual(events[0].device, 'lock');
});

test('household writes reject forbidden keys and a missing mark', () => {
  const engine = createEngine({ learnMs: 7 * 24 * 3600e3, tiers: ['T0'] });
  assert.throws(
    () => engine.setDisplayName('__proto__', 'x'),
    (err) => err instanceof HubvikError && err.code === 'DEVICE_ID_IS_INVALID',
  );
  assert.throws(
    () => engine.setHouseholdGroup('cam', 'constructor'),
    (err) => err instanceof HubvikError && err.code === 'HOUSEHOLD_GROUP_IS_INVALID',
  );
  assert.throws(
    () => engine.changes(),
    (err) => err instanceof HubvikError && err.code === 'CHANGES_MARK_IS_REQUIRED',
  );
  assert.throws(
    () => engine.acknowledge('missing'),
    (err) => err instanceof HubvikError && err.code === 'ACKNOWLEDGE_INCIDENT_IS_INVALID',
  );
});

test('a sharded engine keeps the household name', () => {
  const engine = createShardedEngine({
    learnMs: 7 * 24 * 3600e3,
    shards: 2,
    inline: true,
    tiers: ['T0'],
  });
  engine.setDisplayName('cam', 'Hall camera');
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  assert.strictEqual(engine.house(1_000).devices[0].name, 'Hall camera');
  assert.strictEqual(engine.record(1_000).devices[0].name, 'Hall camera');
});

test('a household book larger than the cap is rejected and leaves the previous book', () => {
  const engine = createEngine({ learnMs: 7 * 24 * 3600e3, householdCap: 1, tiers: ['T0'] });
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  const before = engine.timeline(0);
  const baseline = engine.exportBaseline({ createdAt: 1 });
  baseline.household.events.push({ ts: 2_000, kind: 'device-seen', device: 'lock' });
  assert.throws(
    () => engine.importBaseline(baseline),
    (err) => err instanceof HubvikError && err.code === 'HOUSEHOLD_BOOK_EXCEEDS_CAP',
  );
  assert.deepStrictEqual(engine.timeline(0), before);
  assert.strictEqual(engine.house(1_000).devices[0].device, 'cam');
});

test('baseline import restores the display name and household group', () => {
  const engine = createEngine({ learnMs: 7 * 24 * 3600e3, tiers: ['T0'] });
  engine.setDisplayName('cam', 'Hall camera');
  engine.setHouseholdGroup('cam', 'Hall');
  engine.feed({ device: 'cam', dst: 'a.example', bytes: 10, ts: 1_000 });
  const baseline = engine.exportBaseline({ createdAt: 1 });
  const other = createEngine({ learnMs: 7 * 24 * 3600e3, tiers: ['T0'] });
  other.importBaseline(baseline);
  assert.strictEqual(other.house(1_000).devices[0].name, 'Hall camera');
  assert.strictEqual(other.house(1_000).devices[0].group, 'Hall');
});

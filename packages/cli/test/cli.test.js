'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { createEngine } = require('hubvik');
const { checkRule, replay, doctor, reportHtml, verifyBaseline } = require('../src/lib.js');

test('rules check rejects a regex operator and replay uses the injected engine', () => {
  assert.ok(checkRule({ id: 'bad', on: 'flow', where: { dstPort: { regex: '23' } } }).length > 0);
  assert.deepStrictEqual(checkRule({ id: 'ok', on: 'flow', where: { dstPort: { eq: 23 } } }), []);
  const rows = replay('{"device":"d","dst":"a.example","bytes":10,"ts":1000}\n', {
    createEngine() {
      return {
        on(name, fn) {
          this.listeners[name] = fn;
        },
        listeners: {},
        feed() {
          this.listeners.anomaly({ detector: 'new-destination', ts: 1000 });
        },
        flush() {},
      };
    },
  });
  assert.strictEqual(rows[0].detector, 'new-destination');
  const html = reportHtml(
    '{"ts":1000,"device":"cam","detector":"fan-out","explain":"too many hosts"}\n{"ts":2000,"kind":"incident","device":"cam","stages":["recon"]}\n',
  );
  assert.strictEqual(
    html,
    '<!DOCTYPE html><html><head><meta charset="utf-8"><style>body{font-family:sans-serif}</style></head><body><h1>Timeline</h1><section><h2>cam</h2><ol><li>1000 fan-out<p>too many hosts</p></li><li>2000 incident</li></ol></section><h1>Incidents</h1><ul><li>cam 2000</li></ul><h1>Detectors</h1><ol><li>fan-out 1</li></ol><h1>Sentences</h1><ul><li>cam: fan-out: too many hosts</li></ul></body></html>',
  );
  assert.doesNotMatch(html, /src=/);
});

test('doctor counts clock disorder and inactive detectors', () => {
  const report = doctor(
    '{"device":"d","dst":"a.example","bytes":10,"ts":9000}\n{"device":"d","dst":"b.example","bytes":10,"ts":1000}\nnot-json\n',
    {
      tiers: ['T0'],
      createEngine() {
        return {
          on() {},
          feed() {},
          stats() {
            return {
              detectors: { 'fan-out': { active: false, reason: 'disabled by configuration' } },
            };
          },
        };
      },
    },
  );
  assert.strictEqual(report.clockDisorder, 1);
  assert.strictEqual(report.noSplt, true);
  assert.strictEqual(report.reorderMs5000WouldAbsorb, 0);
  assert.strictEqual(report.malformed, 1);
  assert.deepStrictEqual(report.inactive, [{ id: 'fan-out', reason: 'disabled by configuration' }]);
});

test('replay locks once the learn window has passed', () => {
  /** @type {string[]} */
  const calls = [];
  replay(
    '{"device":"d","dst":"a.example","bytes":10,"ts":1000}\n{"device":"d","dst":"b.example","bytes":10,"ts":5000}\n',
    {
      learnMs: 1000,
      lock: true,
      createEngine() {
        return {
          on() {},
          lock() {
            calls.push('lock');
          },
          feed() {
            calls.push('feed');
          },
          flush() {},
        };
      },
    },
  );
  assert.deepStrictEqual(calls, ['feed', 'lock', 'feed']);
});

test('verifyBaseline checks the engine MAC and the report escapes a device name', () => {
  const engine = createEngine({ learnMs: 0 });
  const summary = engine.exportSummary({ key: 'lab-key', gatewayId: 'gw' });
  const reordered = {
    sig: summary.sig,
    ts: summary.ts,
    groups: summary.groups,
    gatewayId: summary.gatewayId,
  };
  assert.strictEqual(verifyBaseline(reordered, 'lab-key'), true);
  assert.strictEqual(verifyBaseline(reordered, 'other-key'), false);
  const html = reportHtml('{"ts":1,"device":"<cam>","detector":"x"}\n');
  assert.ok(html.includes('&lt;cam&gt;'));
  assert.ok(!html.includes('<cam>'));
});

test('the Kimwolf pivot replay report matches its HTML snapshot', () => {
  const events = fs.readFileSync(path.join(__dirname, 'kimwolf.jsonl'), 'utf8');
  const rows = replay(events, {
    createEngine,
    tiers: ['T0', 'T1', 'T2'],
    learnMs: 0,
    lock: true,
  });
  const html = reportHtml(rows.map((row) => JSON.stringify(row)).join('\n'));
  const snapshot = fs.readFileSync(path.join(__dirname, 'kimwolf.snapshot.html'), 'utf8');
  assert.strictEqual(html, snapshot);
  assert.doesNotMatch(html, /<script/);
  assert.match(html, /adb-exposure/);
  assert.match(html, /blockchain-c2/);
});

test('the HTML report lists destinations, campaigns, and shadow hits', () => {
  const html = reportHtml(
    [
      '{"ts":1,"device":"cam","detector":"new-destination","data":{"dst":"host.example"}}',
      '{"kind":"campaign","devices":["cam","box"],"stages":["c2","spread"]}',
      '{"kind":"shadow-anomaly","device":"cam","detector":"onion-name","shadow":true,"data":{"name":"aaaaaaa.onion"}}',
    ].join('\n'),
  );
  assert.match(html, /<h1>Destinations<\/h1>/);
  assert.match(html, /cam new-destination host\.example/);
  assert.match(html, /<h1>Campaigns<\/h1>/);
  assert.match(html, /cam, box c2, spread/);
  assert.match(html, /<h1>Shadow<\/h1>/);
  assert.match(html, /cam onion-name aaaaaaa\.onion/);
  assert.doesNotMatch(html, /<script/);
});

test('selftest and coverage print the engine report', () => {
  const bin = path.join(__dirname, '../src/bin.js');
  const selftest = spawnSync(process.execPath, [bin, 'selftest'], { encoding: 'utf8' });
  assert.strictEqual(selftest.status, 0, selftest.stderr);
  const rows = JSON.parse(selftest.stdout);
  assert.ok(rows.some((row) => row.scenario === 'horizontal scan' && row.missing.length === 0));
  const events = path.join(__dirname, 'coverage-events.jsonl');
  fs.writeFileSync(events, '{"device":"d","dst":"a.example","bytes":10,"ts":1000}\n');
  const coverage = spawnSync(process.execPath, [bin, 'coverage', events], { encoding: 'utf8' });
  fs.unlinkSync(events);
  assert.strictEqual(coverage.status, 0, coverage.stderr);
  const report = JSON.parse(coverage.stdout);
  assert.strictEqual(report.tiers.T0.eventsSeen, 1);
});

test('house, attention, timeline, and record print the household reads', () => {
  const bin = path.join(__dirname, '../src/bin.js');
  const events = path.join(__dirname, 'household-events.jsonl');
  fs.writeFileSync(events, '{"device":"cam","dst":"a.example","bytes":10,"ts":1000}\n');
  for (const command of ['house', 'attention', 'timeline', 'record']) {
    const run = spawnSync(process.execPath, [bin, command, events], { encoding: 'utf8' });
    assert.strictEqual(run.status, 0, run.stderr);
    const body = JSON.parse(run.stdout);
    if (command === 'timeline') assert.ok(Array.isArray(body.events));
    else if (command === 'attention') assert.ok(Array.isArray(body.items));
    else assert.ok(Array.isArray(body.devices));
  }
  fs.unlinkSync(events);
});

test('doctor attaches the install plan from the sample', () => {
  const report = doctor(
    '{"type":"dns","device":"cam","ts":1000,"qname":"cdn.vendor.example","qtype":"A","rcode":"NOERROR","resolver":"192.0.2.53"}\n',
    { createEngine },
  );
  assert.strictEqual(report.malformed, 0);
  assert.ok(report.plan);
  assert.deepStrictEqual(report.plan.eventTypes, ['dns']);
  assert.deepStrictEqual(report.plan.adapters, ['@hubvik/adapter-dnsmasq']);
  assert.strictEqual(report.plan.options.classSuggest, true);
});

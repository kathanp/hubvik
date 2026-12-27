'use strict';

// The owner screen, the learner, the fence, and device groups, joined to the enforcer.
// Practice mode is the default, so nothing on this computer changes.
// In your own app, after npm install hubvik, use require('hubvik'), require('hubvik/enforce'), and so on.
//
//   node examples/10-owner.js          a short demo that ends by itself
//   node examples/10-owner.js --open   keeps the screen open in your browser

const { randomBytes } = require('node:crypto');
const { createEngine } = require('../packages/core/src/index.js');
const { createEnforcer, createFence, createGroups } = require('../enforce/src/index.js');
const { createLearner } = require('../learn/src/index.js');
const { createOwner } = require('../owner/src/index.js');

const CAMERA = 'aa:bb:cc:dd:ee:01';
const DOORBELL = 'aa:bb:cc:dd:ee:02';
const LAPTOP = 'aa:bb:cc:dd:ee:03';
const VISITOR = 'aa:bb:cc:dd:ee:77';
const DAY = 86_400_000;
const names = new Map([
  [CAMERA, 'Garage camera'],
  [DOORBELL, 'Doorbell camera'],
  [LAPTOP, 'Laptop'],
]);
const say = (/** @type {string} */ text) => process.stdout.write(`${text}\n`);

async function main() {
  const open = process.argv.includes('--open');
  const password = randomBytes(9).toString('base64url');
  const nameOf = (/** @type {string} */ id) => names.get(id);

  // Add phoneChannel, emailChannel, or webhookChannel to get real alerts.
  const phone = {
    name: 'phone',
    send: async (/** @type {any} */ notice) => say(`Alert: ${notice.message}`),
  };
  const viewer = randomBytes(9).toString('base64url');
  const owner = createOwner({
    password,
    channels: [phone],
    // A family member who may look, but not change anything.
    people: [{ name: 'family', password: viewer, role: 'viewer' }],
    // More calm messages about the same device arrive as one.
    joinMs: 600_000,
  });
  const learner = createLearner({
    nameOf,
    onUnusual: owner.notify,
    onAskFirst: (id) => enforcer.askFirst(id, { by: 'learner' }),
    // The mistakes of one device do not take protection away from the others.
    onAskFirstFor: (id, device) => enforcer.askFirst(id, { by: 'learner', device }),
  });
  const enforcer = createEnforcer({
    nameOf,
    // After a block a device comes back slowly, in case the attack is still there.
    watchAfter: true,
    onNotify: owner.notify,
    onAudit: (entry) => {
      learner.onAudit(entry);
      owner.record(entry);
    },
  });
  const fence = createFence({
    nameOf,
    onNotify: owner.notify,
    onAudit: owner.record,
    newDevices: 'hold',
    known: [CAMERA, DOORBELL, LAPTOP],
    // A blocked device that comes back with a new address is held too.
    blocked: () => enforcer.active(),
  });
  // Cameras may never call laptops, with or without an attack.
  const groups = createGroups({
    nameOf,
    onNotify: owner.notify,
    onAudit: owner.record,
    groups: {
      cameras: { devices: [CAMERA, DOORBELL], notTo: ['laptops'] },
      laptops: { devices: [LAPTOP] },
    },
  });
  owner.attach(enforcer, { learner, fence, nameOf });
  await enforcer.start();
  await fence.start();
  await groups.start();

  // Ten ordinary days, so the learner knows what is normal for the doorbell.
  for (let day = 10; day > 0; day -= 1) {
    const ts = Date.now() - day * DAY;
    const answers = [{ type: 'A', value: '203.0.113.20' }];
    learner.observe({ type: 'dns', device: DOORBELL, ts, qname: 'api.doorbell.example', answers });
    const flow = { type: 'flow', direction: 'out', device: DOORBELL, ts, dstIp: '203.0.113.20' };
    learner.observe({ ...flow, bytesOut: 40_000_000 + day * 1_000_000 });
  }

  const engine = createEngine({ learnMs: 0, tiers: ['T0', 'T1'] });
  engine.on('anomaly', (/** @type {any} */ anomaly) => {
    learner.onAnomaly(anomaly);
    enforcer.consider(anomaly);
  });
  const feed = (/** @type {any} */ event) => {
    // Before the engine, so a block can name the devices that were contacted.
    enforcer.observe(event);
    engine.feed(event);
    learner.observe(event);
    fence.observe(event);
    groups.observe(event);
  };
  const visit = (
    /** @type {string} */ device,
    /** @type {number} */ ts,
    /** @type {string} */ ip,
  ) =>
    feed({
      type: 'flow',
      device,
      ts,
      srcIp: device === LAPTOP ? '192.168.1.20' : '192.168.1.10',
      srcPort: 50_000,
      dstIp: ip,
      dstPort: 80,
      proto: 'tcp',
      direction: 'out',
      bytesOut: 40,
      bytesIn: 40,
      pktsOut: 1,
      pktsIn: 1,
      durationMs: 10,
    });

  visit(LAPTOP, 500, '8.8.4.4');
  visit(CAMERA, 1_000, '10.1.0.1');
  engine.lock(CAMERA);
  visit(CAMERA, 2_000, '192.168.1.20');
  for (let i = 1; i <= 21; i += 1) visit(CAMERA, 2_000 + i, `10.2.0.${i}`);
  visit(DOORBELL, 3_100, '192.168.1.20');
  visit(VISITOR, 3_200, '8.8.4.4');
  await enforcer.settled();
  await owner.settled();

  const screen = await owner.listen({ port: open ? 8787 : 0 });
  if (open) {
    say(`\nOpen http://127.0.0.1:${screen.port} and sign in with: ${password}`);
    say(`A family member who may only look signs in with: ${viewer}`);
    say('Press Ctrl+C to stop.');
    setInterval(() => {
      enforcer.tick();
      fence.tick();
      groups.tick();
      learner.tick();
      owner.tick();
    }, 30_000);
    return;
  }
  say('\nDo this first:');
  for (const step of owner.next()) say(`- ${step.text}`);
  say('');
  const block = enforcer.active().find((row) => row.action === 'isolate-device');
  if (block) await enforcer.undo(block.id, { by: 'you' });
  const [score] = learner.scores();
  say(`You pressed Undo. hubvik learned: ${score.detector} was wrong ${score.wrong} time.`);
  say(`Is it safe to turn on? ${learner.readiness().message}`);
  say(owner.summary());
  await screen.close();
}

main();

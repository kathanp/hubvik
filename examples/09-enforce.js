'use strict';

// A camera scans the network. The enforcer shows what it would block.
// Dry-run: nothing on this computer changes.

const { createEngine } = require('../packages/core/src/index.js');
const { createEnforcer } = require('../packages/enforce/src/index.js');

const CAMERA = 'aa:bb:cc:dd:ee:01';
const say = (/** @type {string} */ text) => process.stdout.write(`${text}\n`);

async function main() {
  const enforcer = createEnforcer();
  await enforcer.start();

  const engine = createEngine({ learnMs: 0, tiers: ['T0', 'T1'] });
  engine.on('anomaly', (/** @type {any} */ anomaly) => {
    const proposal = enforcer.consider(anomaly);
    if (proposal) say(`hubvik saw:  ${proposal.detector}, ${proposal.actual}`);
  });

  const visit = (/** @type {number} */ ts, /** @type {string} */ dstIp) =>
    engine.feed({
      type: 'flow',
      device: CAMERA,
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
  visit(1_000, '10.1.0.1');
  engine.lock(CAMERA);
  for (let i = 1; i <= 21; i += 1) visit(2_000 + i, `10.2.0.${i}`);

  const [proposal] = enforcer.pending();
  say(`Proposal:    ${proposal.summary}`);
  const result = await enforcer.approve(proposal.id, { by: 'you' });
  say(`Approved by: you (${result.status}, nothing was changed)`);
  say(`Rule:        ${result.script.trim()}`);
}

main();

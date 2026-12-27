'use strict';

// A camera scans the network. The enforcer decides by itself and tells the owner.
// Practice mode is the default, so nothing on this computer changes.
// In your own app, after npm install hubvik, use require('hubvik') and require('hubvik/enforce').

const { createEngine } = require('../packages/core/src/index.js');
const { createEnforcer } = require('../enforce/src/index.js');

const CAMERA = 'aa:bb:cc:dd:ee:01';
const say = (/** @type {string} */ text) => process.stdout.write(`${text}\n`);

async function main() {
  const enforcer = createEnforcer({
    nameOf: () => 'Garage camera',
    onNotify: (/** @type {any} */ notice) => say(`Message to the owner: ${notice.message}`),
  });
  await enforcer.start();

  const engine = createEngine({ learnMs: 0, tiers: ['T0', 'T1'] });
  engine.on('anomaly', (/** @type {any} */ anomaly) => {
    // Unusual events return null here. They are reported, never blocked.
    if (enforcer.consider(anomaly)) say(`Clear attack: ${anomaly.detector}, ${anomaly.actual}`);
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

  await enforcer.settled();
  const [block] = enforcer.active();
  say(`Undo it with: enforcer.undo('${block.id}', { by: 'you' })`);
}

main();

# hubvik

> Version: 5.0.0 · Updated: 2026-12-27

**hubvik finds attacks on cameras, plugs, TVs, and other smart devices, and can block them.**

It runs on the gateway that your devices use to reach the internet. It learns what is normal for each device, and tells you when a device does something wrong. If you want, it also cuts an attacking device off at the Linux firewall, tells the owner, and shows everything on a small screen.

- One install, no other packages, no cloud, no AI model.
- It only reports until **you** turn blocking on.
- Blocking starts in practice mode, which changes nothing.

> **Status: hubvik 5.0.0 prototype — not validated on real traffic.** On 2026-12-27, before this version was published, `npm view hubvik dist-tags --json` returned `{ "latest": "4.6.0" }`. The firewall rules were checked on a Linux kernel in Docker, not on a real gateway. Open gates: the 0.6 gate, the Raspberry Pi 4 bench, the API freeze, the security review, and the 30-day pilot.

## Install

```
npm install hubvik
```

You need Node.js 22 or newer. Finding attacks works on any system. Blocking needs a Linux gateway with nftables.

## What is inside

One package has four parts. Load only what you need.

| Load this        | What it does                                                        | Think of it as |
| ---------------- | ------------------------------------------------------------------- | -------------- |
| `hubvik`         | Learns each device and reports attacks. It never blocks             | The guard      |
| `hubvik/enforce` | Blocks a clear attack at the firewall for a limited time            | The door lock  |
| `hubvik/learn`   | Remembers which blocks were mistakes, and what is normal at home    | The memory     |
| `hubvik/owner`   | A screen with an Undo button, and alerts by phone, email, or a chat | The phone      |

`require('hubvik')` does not load the other three. If you only want reports, nothing else runs.

## Step 1: find attacks

Give hubvik one event for each connection. It answers with an `anomaly` when something is wrong. Save this as `find.js` and run `node find.js`:

```js
const { createEngine } = require('hubvik');

// learnMs: 0 is only for this demo. Leave it out, and hubvik learns each device for 7 days.
const engine = createEngine({ learnMs: 0 });

engine.on('anomaly', (a) => {
  console.info(`${a.severity}: ${a.detector} on ${a.device}, saw ${a.actual}`);
});

engine.feed({ device: 'camera', dst: 'video.vendor.example', bytes: 2048, ts: 1000 });
engine.feed({ device: 'camera', dst: 'stranger.example', bytes: 2048, ts: 2000 });
```

In a real app, also call `engine.flush(Date.now())` once a minute.

**Where do events come from?** From the logs of your gateway, such as conntrack, DNS logs, or Zeek. You write the few lines that pass them on. The event fields are in the [developer guide](https://github.com/kathanp/hubvik/blob/main/docs/DEVELOPERS.md).

## Step 2: practice blocking

This camera scans the network, and hubvik decides to cut it off. Practice mode is on, so your computer is not changed. Save it as `practice.js` and run `node practice.js`:

```js
const { createEngine } = require('hubvik');
const { createEnforcer } = require('hubvik/enforce');

const CAMERA = 'aa:bb:cc:dd:ee:01'; // a device is blocked by its MAC address

const engine = createEngine({ learnMs: 0, tiers: ['T0', 'T1'] });
const enforcer = createEnforcer({
  onNotify: (notice) => console.info(notice.message), // send this to the owner
});

function connection(ts, dstIp) {
  engine.feed({
    type: 'flow',
    device: CAMERA,
    ts,
    srcIp: '192.168.1.10',
    srcPort: 50000,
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
}

async function main() {
  await enforcer.start();
  engine.on('anomaly', (anomaly) => enforcer.consider(anomaly));

  connection(1000, '10.1.0.1');
  engine.lock(CAMERA); // stop learning: from now on this is "normal"
  for (let i = 1; i <= 21; i += 1) connection(2000 + i, `10.2.0.${i}`); // the scan

  await enforcer.settled();
  const [block] = enforcer.active();
  await enforcer.undo(block.id, { by: 'you' }); // a mistake? one line takes it back
}

main();
```

## Step 3: block for real

Do this on a Linux gateway, after at least 7 days of practice. Your app needs permission to change the firewall.

```js
const { execFile } = require('node:child_process');
const { createEnforcer, checkGateway } = require('hubvik/enforce');

// hubvik never runs a command by itself. It uses only the functions you give it.
function read(args, input = '') {
  return new Promise((resolve, reject) => {
    const opts = { timeout: 5000, maxBuffer: 16_000_000 };
    const child = execFile('nft', args, opts, (err, out) => (err ? reject(err) : resolve(out)));
    child.stdin.end(input);
  });
}
const run = (script) => read(['-f', '-'], script);

async function main() {
  // Changes nothing. Says in plain words what is missing on this gateway.
  const { ok, checks } = await checkGateway({ read });
  if (!ok) throw new Error(checks.find((row) => !row.ok).message);

  const enforcer = createEnforcer({
    dryRun: false, // practice mode off
    run,
    read, // checks once a minute that each block is really there
    onNotify: (notice) => console.info(notice.message),
    protect: {
      macs: ['aa:bb:cc:00:00:01', 'aa:bb:cc:00:00:02'], // this gateway and your router
      addresses: ['9.9.9.9'], // your DNS server
      devices: ['front-door-lock'], // locks, alarms, medical devices: never blocked
    },
  });
  await enforcer.start();
  setInterval(() => enforcer.tick(), 30_000);
}

main();
```

To approve each block yourself, pass `mode: 'approve'`. To turn all blocking off, call `enforcer.stop()`.

## Step 4: everything together

The engine, the lock, the memory, and the owner's screen in one app, in practice mode. Start it with `HUBVIK_PASSWORD` set to a password of at least 12 characters, then open `http://127.0.0.1:8787`.

```js
const { createEngine } = require('hubvik');
const { createEnforcer } = require('hubvik/enforce');
const { createLearner } = require('hubvik/learn');
const { createOwner, phoneChannel } = require('hubvik/owner');

const owner = createOwner({
  password: process.env.HUBVIK_PASSWORD,
  // Install the free ntfy app and subscribe to this topic. Pick your own long, secret name.
  channels: [phoneChannel({ url: 'https://ntfy.sh/pick-your-own-long-secret-topic' })],
});
const learner = createLearner({
  onUnusual: owner.notify,
  // A detector that is often wrong must ask before it blocks again.
  onAskFirst: (detector) => enforcer.askFirst(detector, { by: 'learner' }),
});
const enforcer = createEnforcer({
  onNotify: owner.notify,
  onAudit: (entry) => {
    learner.onAudit(entry);
    owner.record(entry);
  },
});
const engine = createEngine({ tiers: ['T0', 'T1'] });
engine.on('anomaly', (anomaly) => {
  learner.onAnomaly(anomaly);
  enforcer.consider(anomaly);
});

// Call this for every connection that your gateway sees.
function onConnection(event) {
  enforcer.observe(event);
  engine.feed(event);
  learner.observe(event);
}

async function main() {
  owner.attach(enforcer, { learner });
  await enforcer.start();
  await owner.listen();
  setInterval(() => {
    engine.flush(Date.now());
    enforcer.tick();
    learner.tick();
    owner.tick();
  }, 30_000);
}

main();
module.exports = { onConnection };
```

To see the screen with made-up devices, clone this repository and run `node examples/10-owner.js --open`.

## What is blocked, and what is not

| What hubvik sees                             | What happens                                            |
| -------------------------------------------- | ------------------------------------------------------- |
| A clear attack, such as a scan or a flood    | Blocked at once, then the owner is told                 |
| A sudden rush of traffic                     | The device is slowed down for 10 minutes, not cut off   |
| Something unusual, such as a new address     | A report only                                           |
| An address on a bad-address list you load    | A person approves the block first                       |
| An attack from a device on your protect list | An urgent message. It is not blocked                    |
| More than 3 attacking devices in 10 minutes  | It may be wrong, so it stops adding blocks and asks you |

A first block is usually 10 minutes. A repeat is 1 hour, then 24 hours. Every block ends by itself, even if your app crashes, and nothing is ever blocked for longer than 24 hours at a time.

The full guide in plain words: [Blocking with hubvik](https://github.com/kathanp/hubvik/blob/main/docs/ENFORCE.md).

## Upgrading from version 4

Nothing in `require('hubvik')` changed. The same events give the same reports, and your code keeps working. Version 5 adds `hubvik/enforce`, `hubvik/learn`, and `hubvik/owner` to the same package. It has a new first number because hubvik can now block, when you turn that on.

## Engine options

| Option               | Default  | Meaning                                                      |
| -------------------- | -------- | ------------------------------------------------------------ |
| `learnMs`            | 7 days   | Learning period per device, from its first event             |
| `windowMs`           | 60 s     | Traffic window size                                          |
| `tiers`              | `['T0']` | Kinds of events you send. Add `'T1'` for connection details  |
| `sigma`              | 4        | Volume spike sensitivity                                     |
| `minFanout`          | 10       | Never flag fan-out below this many hosts per window          |
| `minBytes`           | 1 MB     | Never flag volume below this per window                      |
| `maxNewDstPerWindow` | 3        | Cap on new-destination alerts per window                     |
| `hourOf`             | UTC hour | Function `(ts) => hour`; pass local time if needed           |
| `fanoutFactor`       | 3        | Fan-out limit is at least this times the learned max         |
| `peakFactor`         | 2        | Volume limit is at least this times the learned max          |
| `correlate`          | `false`  | Copy a DNS or TLS name onto a later flow with the same `uid` |

Options of the other parts: [enforce](https://github.com/kathanp/hubvik/blob/main/enforce/README.md), [learn](https://github.com/kathanp/hubvik/blob/main/learn/README.md), [owner](https://github.com/kathanp/hubvik/blob/main/owner/README.md).

## Limits

- It sees only traffic that passes through the gateway.
- Encrypted traffic hides content. Who, how much, and when stay visible.
- Attacks that stay inside normal behavior are not caught.
- If a device is already hacked while hubvik learns it, that behavior becomes normal. Read the baseline, then use `lock()`.
- It cannot stop the very first packets of an attack.
- Blocking on real Wi-Fi was never tested.
- A hacked gateway defeats everything.

## How well was it tested

The project's own false-positive goal (C6.3) is **not met yet**, so use practice mode first.

IoT-23 malware capture (`eval/results/iot23-malware/iot23.md`): Detection: n too small (17 detected, 17 attack instances). Strict detection: 9/17 = 52.9% (95% Wilson 31.0%–73.8%). False positives: 314 anomalies at medium or above, 72.7037175925926 benign device-days, 4.31889881834587 per benign device-day.

CICIoT2023 was not run. There was no 30-day pilot and no Raspberry Pi 4 measurement. Details and open questions: [validation status](https://github.com/kathanp/hubvik/blob/main/docs/features.md#validation-status).

## More

- [Developer guide](https://github.com/kathanp/hubvik/blob/main/docs/DEVELOPERS.md): events, baselines, rules, and every engine call
- [Every detector](https://github.com/kathanp/hubvik/blob/main/docs/features.md)
- [What changed](https://github.com/kathanp/hubvik/blob/main/packages/core/CHANGELOG.md)
- [Report a security problem](https://github.com/kathanp/hubvik/blob/main/packages/core/SECURITY.md)

Working on hubvik itself: the engine is in `packages/core`, and the other parts are in `enforce`, `learn`, and `owner`. `npm test` runs the tests.

## License

Apache-2.0

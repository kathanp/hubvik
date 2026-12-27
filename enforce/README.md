# hubvik/enforce

Stops a clear attack at the Linux firewall right away, then tells the owner.

It comes with `npm install hubvik`. Nothing else to install.

`hubvik` finds the problem. This part decides whether it is a clear attack, blocks that one device or address for a limited time, and sends a plain message. No person has to approve first. Every block ends by itself, and a person can undo it.

It is a prototype. The rules were checked on a Linux kernel in Docker, not on a real gateway or real traffic.

The full guide, in plain words, is [`docs/ENFORCE.md`](https://github.com/kathanp/hubvik/blob/main/docs/ENFORCE.md).

## Step 1: practice

Practice mode (`dryRun: true`) is the default. It makes the same decisions and sends the same messages, but never touches the firewall.

```js
const { createEngine } = require('hubvik');
const { createEnforcer } = require('hubvik/enforce');

const engine = createEngine({ tiers: ['T0', 'T1'] });
const enforcer = createEnforcer({
  onNotify: (notice) => sendToPhone(notice.message, notice.urgent),
});
await enforcer.start();

engine.on('anomaly', (anomaly) => enforcer.consider(anomaly));
setInterval(() => enforcer.tick(), 30_000);
```

`sendToPhone` is yours: email, SMS, a push message, or a chat bot.

## Step 2: block for real

Run this on a Linux gateway with nftables, as a user that may change the firewall.

```js
const { execFile } = require('node:child_process');
const { createEnforcer, checkGateway } = require('hubvik/enforce');

// Runs nft and returns what it prints.
function read(args, input = '') {
  return new Promise((resolve, reject) => {
    const opts = { timeout: 5000, maxBuffer: 16_000_000 };
    const child = execFile('nft', args, opts, (err, out) => (err ? reject(err) : resolve(out)));
    child.stdin.end(input);
  });
}
const run = (script) => read(['-f', '-'], script);

// Changes nothing. Says what is missing on this gateway.
const { ok, checks } = await checkGateway({ read });
if (!ok) throw new Error(checks.find((row) => !row.ok).message);

const enforcer = createEnforcer({
  dryRun: false,
  run,
  read, // turns on the check once a minute, and packet counts
  onNotify: (notice) => sendToPhone(notice.message, notice.urgent),
  protect: {
    macs: ['aa:bb:cc:00:00:01', 'aa:bb:cc:00:00:02'], // this gateway and the upstream router
    addresses: ['9.9.9.9'], // your DNS server
    devices: ['front-door-lock'], // locks, alarms, medical, building control
  },
});
await enforcer.start();
```

hubvik never runs a command by itself. Only your `run` and `read` functions do. Rules with packet counts need about Linux 5.7 and nftables 0.9.5. `checkGateway` tests that.

To have a person approve each block instead, pass `mode: 'approve'`.

## More protection

```js
createEnforcer({
  // ...
  sameNetwork: true, // also stop a blocked device from reaching its neighbors
  wifi: (args) => runHostapdCli(args), // also take it off the Wi-Fi. Not tested on real Wi-Fi
});
```

**Coming back slowly.** With `watchAfter: true` a device stays slow for 10 minutes after an automatic block ends.

**What was contacted.** Give the enforcer every event, before the engine gets it. Then `touched` on a block, and its message, name the devices at home that the attacker contacted in the last hour:

```js
enforcer.observe(event);
engine.feed(event);
```

**Two kinds of attack.** A device that shows two within an hour is blocked one step longer: 1 hour instead of 10 minutes.

**Slowing down.** `fan-out` and `volume-spike` are suspicious but not certain. The device stays online at 20 packets a second for 10 minutes.

**Allowed places and new devices.**

```js
const { createFence } = require('hubvik/enforce');

const fence = createFence({
  dryRun: false,
  run,
  protect,
  onNotify,
  newDevices: 'hold', // or 'report', or 'off' (the default)
  known: ['aa:bb:cc:00:00:10'], // devices that are already yours
  blocked: () => enforcer.active(), // hold a blocked device that comes back with a new MAC
});
await fence.start();
fence.observe(event); // every event that the engine gets, with DNS answers
setInterval(() => fence.tick(), 30_000);

await fence.allowOnly(camera, ['api.maker.com', '*.cdn.maker.com', '203.0.113.0/24'], {
  by: 'sam',
});
await fence.welcome(newDevice, { by: 'sam' });
```

A fence rule runs out after 1 hour unless `tick()` renews it, so a crash frees your devices.

**Groups that stay apart.**

```js
const { createGroups } = require('hubvik/enforce');

const groups = createGroups({
  dryRun: false,
  run,
  read,
  protect,
  onNotify,
  sameNetwork: true, // also between devices on one Linux bridge
  groups: {
    cameras: { devices: [camera, doorbell], notTo: ['laptops'] },
    laptops: { devices: [laptop] },
  },
});
await groups.start();
groups.observe(event); // every event, to learn each device's address
setInterval(() => groups.tick(), 30_000);
```

Cameras cannot call laptops, but they can answer them. `setGroup` and `removeGroup` change a group while it runs. They are not saved, so keep your groups in your own configuration.

**Repair mode.** A blocked device may reach only its update server, on ports 80 and 443, until the block ends:

```js
await enforcer.repair(id, { by: 'sam', places: ['update.maker.com'] });
```

Give the enforcer every event with `enforcer.observe(event)`, so it sees the DNS answers for that name.

## Calls

| Call                          | What it does                                                               |
| ----------------------------- | -------------------------------------------------------------------------- |
| `consider(anomaly)`           | Give it every anomaly. In `auto` mode it blocks a clear attack             |
| `tick()`                      | Call it every 30 seconds. Reports ended blocks and retries failed ones     |
| `undo(id, { by })`            | Ends one block, and does not repeat it for the same reason for 24 hours    |
| `stop({ by })`                | Kill switch. Removes every block, and adds none until `start()`            |
| `verify()`                    | Reads the firewall now, and puts missing blocks back. `tick()` does it too |
| `repair()` / `endRepair()`    | Opens or closes a few places for a blocked device                          |
| `resume({ by })`              | Turns automatic blocking on again after it paused itself                   |
| `pending()` / `active()`      | What waits for a person, and what is blocked now                           |
| `approve(id, { by, ttlMs? })` | Blocks one waiting target                                                  |
| `reject(id, { by })`          | Refuses one waiting target for 24 hours                                    |
| `status()`                    | Mode, practice or real, started, paused                                    |
| `audit()`                     | The last 1000 steps. Use `onAudit` to store them                           |
| `checkpoint()` / `restore()`  | Keeps blocks and undo choices across a restart. Restore before `start()`   |
| `settled()`                   | Resolves when queued work is done. Useful in tests                         |

A notice has `kind` (`blocked`, `slowed`, `not-blocked`, `ended`, `paused`, `repaired`, `check-failed`), `urgent`, `message`, and an `id` for `undo` or `approve`. Errors are `EnforceError` with a `code`. The options and their defaults are in `src/index.d.ts`.

`askFirst(detector, { by })` makes one detector wait for a person. `allowAuto(detector, { by })` undoes that. Add `device` to do either for one device only.

## Limits

- `touched` knows only devices whose address was seen before, and only traffic that this gateway sees.
- `stopped` counts packets as last read. It is null without `read`, and for a slowed device.
- Groups between two routed networks were checked as rules, not with real packets.
- `sameNetwork` works only when the traffic passes a Linux bridge on this gateway. Two devices on one Wi-Fi radio usually talk without it.
- Names in `allowOnly` need DNS answers in the events. A device that uses encrypted DNS will lose its named places. Repair mode has the same limit.
- A held device gets through for a moment, until its first event is seen. Phones that change their MAC look new each time.

- A block starts after the detector has seen enough to be sure. The first packets of an attack get through.
- It blocks traffic that passes **through** the gateway. Two devices on the same Wi-Fi or switch can still reach each other.
- An isolated device can still reach the gateway itself, so it keeps its address.
- Devices are matched by MAC address. A device that changes its MAC escapes the block, unless `blocked` is set and it still acts the same. That match is a guess, and a second device of the same model can be held by mistake. A device that copies another MAC can get the wrong one blocked.
- Hardware or software flow offload can carry an open connection past the firewall. Turn it off, or expect a block to affect only new connections.
- A destination that is only a name is not blocked, because the firewall needs an address.
- `message`, `summary`, `device`, and `actual` contain text from the network. Escape them before you show them in HTML.
- Keep the checkpoint private. Whoever can edit it can add a block.

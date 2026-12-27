# @hubvik/enforce

Turns hubvik reports into temporary firewall blocks that a person approves.

`hubvik` finds the problem. This package proposes one action, waits for a person to say yes, and writes a rule for the Linux firewall (nftables). Every block ends by itself. It is a prototype: the rules were checked on a Linux kernel in Docker, not on a real gateway or real traffic.

The full guide, in plain words, is [`docs/ENFORCE.md`](https://github.com/kathanp/hubvik/blob/main/docs/ENFORCE.md).

## Try it safely

Dry-run is the default. It returns the rule text and changes nothing.

```js
const { createEngine } = require('hubvik');
const { createEnforcer } = require('@hubvik/enforce');

const engine = createEngine({ tiers: ['T0', 'T1'] });
const enforcer = createEnforcer();
await enforcer.start();

engine.on('anomaly', (anomaly) => {
  const proposal = enforcer.consider(anomaly);
  if (proposal) showToPerson(proposal.summary, proposal.id);
});

// When the person clicks Approve:
const result = await enforcer.approve(id, { by: 'sam' });
// result.script is the rule that would be applied
```

## Block for real

Run this on a Linux gateway with nftables, as a user that may change the firewall.

```js
const { execFile } = require('node:child_process');

function run(script) {
  return new Promise((resolve, reject) => {
    const child = execFile('nft', ['-f', '-'], { timeout: 5000 }, (err) =>
      err ? reject(err) : resolve(),
    );
    child.stdin.end(script);
  });
}

const enforcer = createEnforcer({
  mode: 'approve',
  run,
  protect: {
    macs: ['aa:bb:cc:00:00:01', 'aa:bb:cc:00:00:02'], // this gateway and the upstream router
    addresses: ['9.9.9.9'], // your DNS server
    devices: ['front-door-lock'], // locks, alarms, medical, building control
  },
});
await enforcer.start();
```

This package never runs a command by itself. Only your `run` function does.

## Calls

| Call                          | What it does                                                             |
| ----------------------------- | ------------------------------------------------------------------------ |
| `consider(anomaly)`           | Returns a proposal, or `null`. Blocks nothing                            |
| `pending()` / `active()`      | What is waiting, and what is blocked now                                 |
| `approve(id, { by, ttlMs? })` | Applies one proposal for a limited time                                  |
| `reject(id, { by })`          | Refuses it, and stays quiet about that target for 24 hours               |
| `undo(id, { by })`            | Ends one block early                                                     |
| `stop({ by })`                | Kill switch. Removes every block, and refuses new ones until `start()`   |
| `audit()`                     | The last 1000 steps, with who approved what. Use `onAudit` to store them |
| `checkpoint()` / `restore()`  | Keeps running blocks across a restart. Call `restore()` before `start()` |

Errors are `EnforceError` with a `code`. The options and their defaults are in `src/index.d.ts`.

## Limits

- It blocks traffic that passes **through** the gateway. Two devices on the same Wi-Fi or switch can still reach each other.
- An isolated device can still reach the gateway itself, so it keeps its address.
- Devices are matched by MAC address. A device that changes its MAC escapes the block.
- Hardware or software flow offload can carry an open connection past the firewall. Turn it off, or expect a block to affect only new connections.
- A destination that is only a name is not blocked, because the firewall needs an address.
- `summary`, `device`, and `actual` contain text from the network. Escape them before you show them in HTML.
- Keep the checkpoint private. Whoever can edit it can add a block.

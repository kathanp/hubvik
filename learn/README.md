# hubvik/learn

Learns from the owner's answers and from normal traffic. It comes with `npm install hubvik`. It is a prototype and has not been used on a real network.

It answers four questions:

1. **Which detectors can be trusted?** An undone or rejected block counts as wrong. A confirmed or approved block counts as right. A block that nobody answered counts as neither.
2. **Which places does a device normally reach?** A place counts after it was seen on 3 different days. The list is ready after 7 days.
3. **Is this device acting oddly?** It is compared with its own last 14 days, and with other devices of the same kind.
4. **Is it safe to turn real blocking on?** It counts what happened in practice.

```js
const { createLearner } = require('hubvik/learn');

const learner = createLearner({
  onAskFirst: (detector) => enforcer.askFirst(detector, { by: 'learner' }),
  // optional: ask first for one device, so the others keep their protection
  onAskFirstFor: (detector, device) => enforcer.askFirst(detector, { by: 'learner', device }),
  onUnusual: (notice) => owner.notify(notice), // optional
  kindOf: (device) => (device.startsWith('cam') ? 'camera' : null), // optional
});

// createEnforcer({ onAudit: (entry) => learner.onAudit(entry), ... })
engine.on('anomaly', (anomaly) => learner.onAnomaly(anomaly));
learner.observe(event); // every event that the engine gets
setInterval(() => learner.tick(), 30_000);

learner.scores(); // [{ detector, right, wrong, unanswered, trust, askFirst }]
learner.places('camera'); // { ready, why, places, ignored }
learner.habits('camera'); // { days, usualBytes, mostBytes, todayBytes, hours, ... }
learner.clues('camera'); // { signs, several }: small signs in the last 24 hours
learner.twins(); // devices that differ from the others of their kind
learner.readiness(); // { ready, verdict, message, ... }
learner.unanswered(); // ended blocks to ask the owner about
learner.confirm(id, { by }); // it was an attack
learner.deny(id, { by }); // it was a mistake
```

## What it may do

It can make blocking **more careful** by itself: a detector that is often wrong starts to ask first. It can never make blocking stronger, and nothing is blocked for being unusual. A list of places is only a suggestion until a person accepts it.

## The method

The trust score is a Beta estimate, `(right + 1) / (right + wrong + 2)`. One device gives one vote per detector per day. There is no neural network: the repository has too few real attacks to train one, and every number here can be explained.

## What counts as unusual

| Reason    | When                                                                                                                                       |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `amount`  | Today is at least 5 times the highest of the last 14 days, and at least 10 MB. It starts after 7 days                                      |
| `hour`    | Active at an hour when it never was before. It starts after 14 days, and only for a device that is active at 12 hours of the day or fewer  |
| `twin`    | Of at least 3 devices of one kind, it is the only one with a server name of its own, or it sends more than 5 times as much as the next one |
| `growth`  | The middle of the last 7 days is at least 3 times that of the 7 days before, and at least 10 MB. At most once a week                       |
| `several` | 3 different kinds of small signs within 24 hours, for a device known for 7 days. Signs less than 10 minutes apart count as one             |

A small sign is one of the reasons above, or a soft detector of `hubvik` such as `new-country` or `dga`. The list is in `src/clues.js`.

These numbers are starting values. They were not measured on real homes.

## When it says "ready"

All of these must be true: 7 days with traffic in practice mode, an answer for every practice block, and no mistake that could happen again. It cannot promise that nothing will go wrong.

## Against an attacker who tries to teach it

- After a clear attack, places first seen in the last 24 hours are dropped, and the device teaches nothing for 24 hours.
- A full list stops learning. A scan cannot push the real places out.
- One wild day can raise "normal" to at most twice the old highest. Slow growth over many days is still learned, but `growth` reports it.
- An attacker who stays quiet for days before attacking can still become "normal". Read the list before you accept it.

Store `checkpoint()` and load it with `restore()`. Keep it private.

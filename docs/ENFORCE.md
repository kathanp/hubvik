# Blocking with hubvik

This guide explains `hubvik/enforce` in plain words. It assumes no knowledge of the code.

## The idea

Think of a building with a guard and a locked door.

- **`hubvik` is the guard.** It watches each device and says when something looks wrong. It never touches the door.
- **`hubvik/enforce` is the door.** When the guard sees a clear attack, it locks that one door at once, then calls the owner.

Two helpers work with the door:

- **`hubvik/owner` is the phone and the control panel.** It sends alerts and shows a screen with an Undo button.
- **`hubvik/learn` is the memory.** It remembers which blocks were mistakes, and what is normal for each device.

All of them come with one install: `npm install hubvik`. Each part runs only when your code loads it. If you only want reports, use only `require('hubvik')`, and nothing is ever blocked.

## What happens in an attack

1. A camera starts scanning the network.
2. `hubvik` reports `horizontal-scan`.
3. The Linux firewall cuts the camera off right away. Nobody has to approve. Everything else keeps working.
4. The owner gets a message: "Blocked: Garage camera was scanning for other devices to attack. It is cut off from the internet and other routed networks for 10 minutes."
5. After 10 minutes the block ends by itself. If the camera attacks again, the next block is 1 hour, then 24 hours.
6. If the block was a mistake, the owner undoes it. hubvik does not block that device for the same reason for 24 hours.

## What is blocked, and what is not

| What hubvik sees                                                      | What happens                                           |
| --------------------------------------------------------------------- | ------------------------------------------------------ |
| A clear attack                                                        | Blocked at once, then the owner is told                |
| A sudden rush of traffic or of new places (`volume-spike`, `fan-out`) | The device is slowed down for 10 minutes, not cut off  |
| Something only unusual, such as a new address                         | hubvik reports it as before. Nothing is blocked        |
| An attack from a device on your protected list                        | Urgent message. Not blocked, so check it yourself      |
| An address on a bad-address list (`threat-intel-match`)               | Message. A person approves it, unless you change that  |
| More than 3 devices attacking within 10 minutes                       | Urgent message. No new automatic blocks until `resume` |

Unusual is not the same as an attack. A software update or a new app is also unusual, and blocking all of those would break devices every week.

**Cut off the device.** Used when the device itself is doing harm: `brute-force-out`, `horizontal-scan`, `packet-flood`, `proxy-relay`, `spam-relay`.

**Block one address for one device.** The device can still reach everything else: `coap-amplification`, `egress-flood`, `reflection-participation`, `tftp-activity`, `tor-or-proxy`, `threat-intel-match`.

**Slow a device down.** The device stays online at a low speed: `fan-out`, `volume-spike`.

No other detector can lead to a block. Building-control (`ot-*`) detectors are left out on purpose, because blocking a controller could stop heating or cooling.

### Why some first blocks are longer

Some detectors report the same address only once. After a 10-minute block, that attack could go on with no second report. So those start at 24 hours, on that one address only: `coap-amplification`, `reflection-participation`, `tftp-activity`, `tor-or-proxy`, `threat-intel-match`. Two report once an hour, so they start at 1 hour: `proxy-relay`, `spam-relay`.

## The owner screen

Run `node examples/10-owner.js --open` to see it with made-up devices. It shows:

- **Do this first**: at most 3 things, the most important one on top
- what is blocked now, with **Undo, this was a mistake** and **Yes, it was an attack**
- what waits for you: blocks to approve, new devices (**It is mine** or **Not mine, keep it off**), and old blocks that nobody answered
- whether practice went well enough to turn real blocking on
- devices you could limit, with **Allow only these places**
- a page for each device: what to do now, what is normal for it, and what happened to it
- the last 7 days in a few sentences, also sent to you once a week
- **Send a test alert**, and a button that turns all blocking off

**Family.** Each person can have a password. An `owner` may do everything. A `helper` may undo a block, answer questions, and refuse a new device. A `viewer` may only look. The log keeps the name.

**Quiet hours.** At night only urgent alerts are sent. The others arrive together in the morning.

Alerts can go to a phone, an email address, or a chat service. You add your own account. Setup: [`owner/README.md`](../owner/README.md).

Messages about one device that come close together are shown as one story. With `joinMs` your phone also gets the calm ones as one message. Urgent messages never wait.

## Smart choices during an attack

These are fixed rules, not AI:

- **What else to check.** A block names the devices at home that the attacker contacted in the hour before. They may need a look too.
- **Two different attacks.** If a device shows two kinds of attack within an hour, its next block is one step longer.
- **A careful return.** With `watchAfter`, a device comes back slowly for 10 minutes after its block. If the attack is still there, the next block is longer. This is off by default, because a device that was blocked by mistake is then slow for longer.

## Allowed places only

A camera needs its maker's servers and little else. After 7 days hubvik can suggest the list of places the camera uses. When you accept it, every other place is stopped, including places that hubvik has never heard of.

This also stops new features and updates from a new address. If a device stops working, remove the limit on the screen.

## Groups that stay apart

You can say "cameras may never call laptops". This works all the time, not only in an attack. A laptop can still open the camera's picture, because the camera may answer.

You choose the groups. By default this covers devices on different networks. For devices on one network, set `sameNetwork: true`. That works only when their traffic passes a Linux bridge on this gateway.

## Checking the lock

Blocking is only worth something if the block is really there. Once a minute hubvik asks the firewall what it holds.

- If a block is missing, for example because another program cleared the firewall, hubvik puts it back and tells you.
- If it cannot check, you get an urgent message.
- The screen shows how many packets each block stopped. That is the proof that it works.

Before you turn real blocking on, `checkGateway` tests your router and changes nothing. It says in plain words what is missing.

## Repairing a blocked device

A hacked camera often needs an update, but a blocked camera cannot get one. Open the device's page, type the update server of its maker, and the device may reach only that server. Everything else stays blocked. It ends when the block ends.

## A blocked device that comes back in disguise

A device can change its hardware address to escape a block. hubvik compares a new device with the blocked ones: what it says when it joins the network, and which servers it asks for. If they match and the blocked one went silent, the new one is kept off the internet and you are asked.

This is a clue, not proof. A second camera of the same model can look the same, so you decide. A device that also changes its behavior is not caught.

## New devices

With `newDevices: 'hold'`, an unknown device gets no internet until you say it is yours. With `'report'`, you are only asked. It is off by default, because phones that change their hardware address look new again and again.

## What hubvik learns, and what it may not do

It learns what is normal for each device: how much it sends in a day, at which hours it is active, and which places it visits. It tells you when:

- a device sent at least 5 times more than on its highest day of the last 14
- a device is active at an hour when it never was before
- one of your cameras acts differently from all the other cameras (you need at least 3)
- a device slowly sends more and more: 3 times more this week than the week before
- a device shows 3 different small signs on one day, such as more data, an unusual hour, and strange names. One sign alone is normal. Signs within 10 minutes of each other count as one, and a device must be known for 7 days

These are messages only. Nothing is blocked for them.

It also answers **"Is it safe to turn on?"** It says yes only after 7 days of practice, when every practice block has an answer and no mistake could happen again.

The rules it follows:

- When you press Undo, the detector behind that block loses trust. After 2 mistakes that are at least 20% of its answers, it must ask you first.
- If all mistakes came from one device, it asks first for that device only. The others keep their protection.
- Learning can only make blocking more careful. Blocking more always needs a person, so an attacker cannot teach hubvik to block your good devices.
- It uses simple counting, not deep learning. The recordings here have 17 attacks, all from one device. That is far too few to train a large model.

## Safety built in

| Rule                   | How it works                                                                                                     |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Practice first         | Practice mode is on until you turn it off. It sends the messages and changes nothing                             |
| Every block ends       | 24 hours at most. The Linux kernel holds the timer, so it ends even if your app crashes                          |
| Some things are exempt | You list the gateway, DNS server, locks, and alarms in `protect`. Real blocking will not start without a gateway |
| It doubts itself       | If many devices look like attackers at once, it may be wrong, so it stops adding blocks and calls you            |
| Limits                 | At most 32 blocks at a time and 10 automatic blocks an hour. A person can approve 10 more                        |
| Undo and kill switch   | `undo()` ends one block. `stop()` removes all of them                                                            |
| Failed commands        | If the firewall command fails, you get an urgent message and it tries again                                      |
| It checks itself       | It reads the firewall back once a minute and repairs a missing block                                             |
| A record               | Every step is logged, with the name of the person when there was one                                             |
| Your rules are safe    | It uses its own firewall table and never edits yours                                                             |

## How sure are we

Be careful here. The numbers are small.

- In the IoT-23 recordings (`eval/results/scorecard.json`), none of the 11 blocking detectors, and neither of the 2 slowing ones, gave a false alarm in about 72.7 device-days of normal traffic. With so little data, the true rate could still be up to about 1 in 20 device-days for each detector.
- Only 4 of the 11 fired on attack traffic there: `brute-force-out`, `packet-flood`, `spam-relay`, and `tftp-activity`. The others were tested only with made-up attacks.
- `threat-intel-match` had no list to check, so it was never tested there. That is why it asks a person.
- It has not run on a real home or office gateway.

This is why practice mode comes first.

## What it cannot do

- Stop the very first packets. hubvik must see enough of an attack to be sure.
- Keep groups apart, or stop a blocked device, between two devices on the same Wi-Fi radio, unless your access point is under hubvik's control (`wifi`). That part was never tested on real Wi-Fi. For devices on a Linux bridge, `sameNetwork` works.
- Always recognize a blocked device that changes its hardware (MAC) address. It is held only when it still acts the same. A device that copies another one's address can also get the wrong device blocked.
- Block a website known only by name. The firewall needs an address.
- Run on Windows or macOS gateways. It needs Linux with nftables.
- Cut open connections when the router uses flow offload. Turn offload off.
- Send alerts without your own account at an alert or mail service.
- Install itself. A developer still has to connect it to a gateway's traffic.

## Try it

This runs on any computer and changes nothing:

```
node examples/09-enforce.js
```

To check the real firewall rules, start Docker and run:

```
node scripts/enforce-linux-check.mjs
```

It builds a tiny network with a camera, a plug, a router, and a fake internet. It then confirms with real packets that:

- the bad device is blocked with no person, the others still work, and the block ends
- a deleted block is noticed and put back, and stopped packets are counted
- repair mode opens only the server you named
- groups on one bridge stay apart, and answers still pass

Groups between two routed networks were only tested as rules, not with real packets.

The setup code for a real gateway is in [`enforce/README.md`](../enforce/README.md).

## Turning it on for a real network

1. Fill in `protect`: the gateway, the upstream router, the DNS server, and every lock, alarm, and medical device.
2. Run `checkGateway` and fix what it says.
3. Set up alerts with `hubvik/owner`. Press **Send a test alert** and check that it arrives.
4. Leave practice mode on for at least 7 days. Answer each practice block on the screen, until it says **Ready**.
5. Try `undo` and `stop`, so you know them before you need them.
6. Set `dryRun: false`, and pass `read` so that blocks are checked.

## What comes next

1. A 30-day pilot on a real network, counting how many blocks were wrong.
2. One command that connects a gateway's logs to all of this, so no developer is needed.
3. A test on real Wi-Fi.

None of these is done yet.

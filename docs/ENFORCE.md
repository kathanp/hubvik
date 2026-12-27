# Blocking with hubvik

This guide explains `@hubvik/enforce` in plain words. It assumes no knowledge of the code.

## The idea

Think of a building with a guard and a locked door.

- **`hubvik` is the guard.** It watches each device and says when something looks wrong. It never touches the door.
- **`@hubvik/enforce` is the door.** It suggests what to lock, waits for a person to agree, and unlocks by itself later.

They are separate packages. If you only want reports, install only `hubvik`, and nothing changes for you.

## What happens, step by step

1. A camera starts scanning the network.
2. `hubvik` reports `horizontal-scan`.
3. `@hubvik/enforce` makes a proposal: "Cut the camera off from the internet and other routed networks".
4. Your app shows it to a person, with Approve and Reject.
5. If they approve, the Linux firewall blocks the camera. Everything else keeps working.
6. After 10 minutes the block ends by itself. A person can also undo it sooner.

## The two actions

**Isolate a device.** Used when the device itself is doing harm:

`horizontal-scan`, `packet-flood`, `brute-force-out`, `spam-relay`, `proxy-relay`, `reflection-participation`, `coap-amplification`

**Block one destination for one device.** Used when one address is the problem. The device can still reach everything else:

`threat-intel-match`, `tor-or-proxy`, `egress-flood`, `tftp-activity`

No other detector can lead to a block. Building-control (`ot-*`) detectors are left out on purpose, because blocking a controller could stop heating or cooling.

## Why a person must approve

hubvik still gives false alarms, and its accuracy on real homes has not been measured. A wrong block could cut off a lock or an alarm. There is no automatic mode. Adding one needs a real 30-day pilot first.

## Safety built in

| Rule                   | How it works                                                                                                              |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Safe by default        | Dry-run shows the rule and changes nothing                                                                                |
| Every block ends       | 10 minutes by default, 24 hours at most. The Linux kernel holds the timer, so it ends even if your app crashes            |
| Some things are exempt | You list the gateway, DNS server, locks, and alarms in `protect`. Real blocking will not start without a protected router |
| Kill switch            | `stop()` removes every block at once                                                                                      |
| Limits                 | At most 32 blocks at a time and 10 approvals per hour                                                                     |
| A record               | Every step is logged with the name of the person                                                                          |
| Your rules are safe    | It uses its own firewall table and never edits yours                                                                      |

## What it cannot do

- Stop two devices on the same Wi-Fi from talking to each other. That traffic does not pass through the gateway.
- Block a device that changes its hardware (MAC) address.
- Block a website known only by name. The firewall needs an address.
- Run on Windows or macOS gateways. It needs Linux with nftables.
- Cut open connections when the router uses flow offload. Turn offload off.

## Try it

This runs on any computer and changes nothing:

```
node examples/09-enforce.js
```

To check the real firewall rules, start Docker and run:

```
node scripts/enforce-linux-check.mjs
```

It builds a tiny network with a camera, a plug, a router, and a fake internet. It then confirms with real packets that only the bad device is blocked.

The setup code for a real gateway is in [`packages/enforce/README.md`](../packages/enforce/README.md).

## Before you use it on a real network

1. Run in dry-run for a while, and read what it would have blocked.
2. Fill in `protect`: the gateway, the upstream router, the DNS server, and every lock, alarm, and medical device.
3. Switch to `approve` with a short time, such as 2 minutes.
4. Practice `undo` and `stop` before you need them.

## What comes next

1. An Approve / Reject screen, so a person does not need code.
2. A 30-day pilot on a real network, counting how many proposals were wrong.
3. Automatic short blocks, only for detectors that did well in that pilot.
4. Approved-destination lists: a thermostat may reach only its maker.

None of these is built yet.

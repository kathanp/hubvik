# Changelog

## 0.1.0

First version. `createEnforcer` turns 11 hard-rule detectors into two actions: isolate a device, or stop one device from reaching one address.

In `auto` mode, the default, 10 of them block at once with no person, and `onNotify` tells the owner. `threat-intel-match` waits for a person. A repeat is blocked for longer: 10 minutes, 1 hour, 24 hours. A detector that reports an address only once starts at 24 hours, and one that reports hourly starts at 1 hour. An undone block is not repeated for the same reason for 24 hours. More than 3 devices in 10 minutes pauses automatic blocking until a person resumes it. In `approve` mode a named person approves each block.

`fan-out` and `volume-spike` slow a device down instead of blocking it. `sameNetwork` also blocks across a Linux bridge. `wifi` drives `hostapd_cli` and was not tested on real Wi-Fi. `askFirst` and `allowAuto` change which detectors may act alone.

`createFence` limits a device to the places a person allowed, and can hold new devices until the owner answers.

`read` lets the enforcer, the fence, and the groups read the firewall back once a minute. A missing block is put back and reported, and `stopped` counts the packets of each block. `checkGateway` tests a gateway and changes nothing.

`createGroups` keeps groups of devices apart, with or without an attack. `repair` lets a blocked device reach only its update server. With `blocked`, the fence holds a new device that seems to be a blocked one with a new MAC, and asks.

A block names the devices at home that the attacker contacted (`touched`). Two kinds of attack within an hour make a block one step longer. With `watchAfter` a device comes back slowly. `askFirst` and `allowAuto` can apply to one device.

`dryRun` is on by default: same decisions, same messages, no firewall change. The kernel ends each block, after 24 hours at most. All rules live in the table `inet hubvik_enforce`. The host supplies the function that runs `nft`.

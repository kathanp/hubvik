# Changelog

## 0.1.0

First version. `createEnforcer` turns 11 hard-rule detectors into two actions: isolate a device, or stop one device from reaching one address. Dry-run is the default. In `approve` mode a named person approves each block, and nothing is blocked automatically. The kernel ends each block, after 10 minutes by default and 24 hours at most. All rules live in the table `inet hubvik_enforce`. The host supplies the function that runs `nft`.

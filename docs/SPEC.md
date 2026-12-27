# hubvik — Package Specification (v3.4, sequential evidence and contagion)

|              |                                                                                                                                          |
| ------------ | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Package      | `hubvik` (chosen 2026-10-20, renamed from `iotwarden`; npm exact name unclaimed on 2026-10-20; trademark search still owed by the human) |
| Spec version | 3.9 draft, 2026-10-31                                                                                                                    |
| Supersedes   | 3.2, 3.1, 3.0 and 2.1. Everything earlier that is not changed here still applies                                                         |
| Covers       | Core engine 0.1 → 1.0, plus the full detector catalog through 1.x                                                                        |
| Runtime      | Node.js ≥ 22 (18 and 20 are end-of-life), CommonJS + `.d.ts`, zero runtime dependencies in core                                          |
| License      | Apache-2.0                                                                                                                               |
| Author       | Kathan Patel                                                                                                                             |

Earlier drafts, newest first.

3.9 adds 0.20, Part J, and WP-61 onward. Planning only, no behavior change.

3.8.1 (2026-10-31) is the docs reconcile and adds 0.19. No behavior change. 3.8 (2026-10-25) adds 0.13 and B25, four shadow rows for 2.0.1. D-107 to D-110 are `[PROPOSED]`. 3.7 (2026-10-25) added 0.12 and B24. D-102 to D-106 are `[PROPOSED]`.

3.6 (2026-10-24) added 0.11 conntrack. 3.5 (2026-10-24) added 0.10 `correlate`. 3.4 (2026-10-23) added 0.9, Part H, B23, WP-52 to WP-58, and Q-26 to Q-28. D-112 and D-87 to D-94 are `[PROPOSED]`.

3.3 (2026-10-21) added 0.8, A2.1b, B22, Part G, WP-39 to WP-51, and Q-20 to Q-25. D-45 to D-84 and the CPU cap D-85 were approved as starting values on 2026-10-21. D-44 stays the shadow-median gate.

3.2 (2026-10-20) added 0.6, 0.7, WP-28 to WP-38, and Q-14 to Q-19. 3.1 (2026-10-18) added 0.5, B21, Part F, and WP-11 to WP-26. 3.0 (2026-10-17) added Part 0, A2.3, A4.1, A7.1, B20, C6, and Part E.

**Start here (3.9).** Read 0.20 first. It is the roadmap from 3.3.0 through 5.0.0. 3.3.0, 3.4.0, and 3.5.0 are built. 4.0.0 ships the four household reads. 4.1.0 ships the past reads. 4.2.0 ships the signed daily sketches. 4.3.0 ships the setup plan from `doctor`. 4.4.0 ships the signed attestation. 4.5.0 ships the household record. 4.6.0 ships the corrected `horizontal-scan` hint and the source of the 0.23 packages. 5.0.0 ships them inside `hubvik`. The twenty 0.21 detector names are planned and not built. Then read 0.19. It records deviations as of 2026-10-31 and changes no behavior. Then read 0.6, 0.7, 0.8 and 0.9. 0.6 and 0.7 say what is true about the tree on 2026-10-20 and how AUTOPILOT reads this file. 0.8 says what 3.3 adds. 0.9 says what 3.4 adds and what may be built while the 0.6 gate is open. The 3.4 work packages are WP-52 to WP-58 in Part E. Part H specifies them.

**How to read this.** Part 0 says what is wrong with the current tree and must be fixed before anything new is built. Part A is the engine. Part B is every detector worth building, each tagged with the release it belongs in and the input it needs. Part C covers scoring, operations, evaluation and the roadmap. Part D lists what is deliberately left out. **Part E is the ordered work list for the coding agent.** Part F (3.1) specifies advanced engine capabilities; its work packages are WP-11 to WP-26. Part G (3.3) specifies false-positive reduction, evidence fusion, integrity and advanced statistical capabilities; its work packages are WP-39 to WP-51. Part H (3.4) specifies sequential alert control and contagion; its work packages are WP-52 to WP-58. Part J (planned) specifies evidence, noise, and operator intelligence for 3.3.0 to 3.5.0; its work packages are WP-61 to WP-69. Appendix B lists the sources behind every threat claim in this file.

**Rule for the coding agent.** When a run is started with `AUTOPILOT.md`, that playbook decides how the work is split, tested, and committed, and this file decides what the behavior is (0.7). Without AUTOPILOT, work only from Part E, one work package at a time, in order. A work package is done when its Definition of Done and the gate pass. Then stop and wait for the human. If this spec and the code disagree and Part 0 does not already say which one wins, write the question in `docs/QUESTIONS.md` and stop.

---

# PART 0 — RECONCILIATION WITH THE 0.4.0 TREE

## 0.1 Status, stated plainly

- 0.4.0 has 105 detectors and passes its unit gate (91 tests, 97 % lines, 85 % branches).
- **None of the release gates in C10 for 0.2, 0.3 and 0.4 were met.** No CICIoT2023 run, no IoT-23 run, no 30-day pilot. The code moved forward; the evidence did not.
- From 3.0 on, the C10 gate column is binding. A release whose gate is not met ships with the status line `prototype — not validated on real traffic` and **may not add new detector rows** beyond the ones listed in Part E. More detectors on an unmeasured engine add false positives faster than they add detection.

## 0.2 Blocking defects found in the 0.4.0 design

These are not new features. They are places where the shipped behavior cannot do what the spec claims. Each has a work package in Part E.

| #   | Defect                                                                                                                                                                                                                                                   | Why it matters                                                                                                                                                                    | Fix (WP) |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| D1  | The benign gates (`benign.test.js`, `benign-matrix.test.js`) run with the default `tiers: ['T0']`. Every T1–T5 detector (about 85 of 105) is **off** during them. Their false-positive behavior has never been tested on benign traffic, even simulated. | "Silent on benign" is claimed for detectors that were never turned on in a benign run.                                                                                            | WP-1     |
| D2  | `went-silent` is evaluated only when the device sends its next event.                                                                                                                                                                                    | A bricked, unplugged or attacker-silenced device never sends again, so it never alerts. The detector misses exactly the case in its own description.                              | WP-2     |
| D3  | Any backward timestamp is dropped and fires `clock-jump`.                                                                                                                                                                                                | A real gateway merges conntrack, dnsmasq and Zeek streams. They interleave a few milliseconds to seconds out of order. Real deployments would drop good events and page on noise. | WP-2     |
| D4  | Enabling a tier does not check that events of that tier arrive.                                                                                                                                                                                          | If `tiers` includes T2 and the dnsmasq adapter dies, 11 DNS detectors go blind with no signal. `input-gap` only catches total silence.                                            | WP-3     |
| D5  | `SUSPICIOUS_LEARNING` is specified in B10 but not emitted. Learning warnings go out under other codes.                                                                                                                                                   | Hosts cannot filter on the documented code. The "review before `lock()`" step has nothing stable to key on.                                                                       | WP-3     |
| D6  | One event can fire two detectors that describe the same fact (`dns-rebinding` + `private-answer-for-public-name` on `0.0.0.0`; `reflection-participation` + `coap-amplification` on 5683). Both add to the incident score.                               | Double counting inflates incident scores and makes `critical` cheaper to reach than C1 intends.                                                                                   | WP-4     |
| D7  | LAN tables on `ctx.scratch` (ARP bindings, DHCP leases, fleet-wave rows) are process memory, not baseline.                                                                                                                                               | After a gateway reboot the first ARP binding seen is learned as truth. If the attacker answers first, the spoofed binding becomes the baseline.                                   | WP-7     |
| D8  | `packet-flood` requires < 100 bytes/packet.                                                                                                                                                                                                              | Large-payload UDP and GRE floods, the shape used by Mirai-class "plain UDP" attacks, pass under it. Only the T0 `volume-spike` remains, which is not a hard rule.                 | WP-6     |
| D9  | C6 plans to convert N-BaIoT to T1/T2 events. N-BaIoT is published as 115 pre-computed statistical features per record, not as flows or PCAP.                                                                                                             | That conversion is impossible. The eval plan as written cannot run.                                                                                                               | WP-9     |
| D10 | `new-domain-family` is specified as a "bundled Public Suffix List snapshot". The code ships a curated subset because of the 500 KB pack cap.                                                                                                             | Spec and code disagree. The spec is corrected below (B1 note), not the code.                                                                                                      | WP-0     |
| D11 | The catalog total (118) is hand-counted and already disagrees with the table rows.                                                                                                                                                                       | Hand-maintained counts drift. Counts are now generated (see "Catalog total").                                                                                                     | WP-0     |
| D12 | `discovery` events are specified in A2.1 but `feed()` rejects `type: 'discovery'`.                                                                                                                                                                       | Spec promises an input the code throws on.                                                                                                                                        | WP-0     |

## 0.3 What wins when spec and code disagree

| Topic                                         | Winner                                   |
| --------------------------------------------- | ---------------------------------------- |
| Numeric defaults in "Defaults shipped in 0.x" | Code, until a WP changes both together   |
| Public suffix data                            | Code (curated subset), spec updated      |
| `anomaly.hardRule` meaning                    | Code: "emitted while device learning"    |
| Anything in 0.2 above                         | This spec. The code changes in that WP   |
| Anything else                                 | Neither. Write it in `docs/QUESTIONS.md` |

## 0.4 Modules and phases

`[X]` is in the tree. `[ ]` is not. Versions below are the local `package.json` versions. On 2026-10-31, `npm view hubvik dist-tags --json` returned `{ "latest": "3.2.0" }`. Every `@hubvik/*` package returned 404 (not published).

### Modules

- [x] `hubvik` (`packages/core`) 3.2.0
  - [x] Engine
  - [x] Baseline version 2, with version 1 import
  - [x] Baseline version 3, with version 2 and version 1 import
  - [x] Incidents
  - [x] Detectors through release 0.5
  - [x] Shadow mode, canaries, explain, identity, feedback, graph, campaigns, and the rule language
  - [x] B21 rows through WP-21, all `mode: 'shadow'`
  - [x] B24 rows, all `mode: 'shadow'`, off unless `shadow` selects them
  - [x] B25 rows, all `mode: 'shadow'`, off unless `shadow` selects them
  - [x] npm dist-tag `latest` is 3.2.0, viewed 2026-10-31. That output has no `next` tag. Scoped packages returned 404
- [x] `@hubvik/adapter-conntrack` 0.3.1 — `conntrack` lines to flow events
- [x] `@hubvik/adapter-dnsmasq` 0.2.1 — dnsmasq query lines to DNS events
- [x] `@hubvik/adapter-zeek` 0.2.1 — Zeek JSON logs
- [x] `@hubvik/adapter-suricata-eve` 0.2.1 — Suricata EVE JSON
- [x] `@hubvik/export-ocsf` 0.2.0 — OCSF Detection Finding, class_uid 2004
  - [x] `ocsfVersion` default `1.4.0`
- [x] `@hubvik/export-syslog` 0.1.1 — RFC 5424 and a CEF message
- [x] `@hubvik/export-webhook` 0.1.0 — POST with retry, backoff, and HMAC
  - [x] The caller supplies `fetch`
- [x] `@hubvik/adapter-unbound` 0.1.0 — UNVERIFIED
- [x] `@hubvik/adapter-ipfix` 0.1.1 — UNVERIFIED
- [x] `@hubvik/adapter-openwrt` 0.1.0 — UNVERIFIED
- [x] `@hubvik/adapter-nftables` 0.1.1 — UNVERIFIED
- [x] `@hubvik/adapter-ssdp` 0.1.1 — UNVERIFIED
- [x] `@hubvik/export-prometheus` 0.1.0 — UNVERIFIED
- [x] `@hubvik/export-ecs` 0.1.0 — UNVERIFIED
- [x] `@hubvik/export-mqtt` 0.1.1 — UNVERIFIED
- [x] `@hubvik/respond-nftables (text only)` 0.1.2 — UNVERIFIED
- [x] `@hubvik/cli` 0.1.4 — UNVERIFIED
- [x] `@hubvik/indicators-file` 0.1.0 — host-local indicator file. No bundled feed.
- [x] `@hubvik/mud` 0.1.0 — MUD JSON to `loadMud` allows. No ACL install.
- [x] `@hubvik/trail` 0.1.0 — host-local trail file. No bundled hosts.
- [x] `@hubvik/decisions-file` 0.1.0 — host-local decisions file. No ban.
- [x] `@hubvik/rules-file` 0.1.0 — host-local JSON rules. No regular expressions.
- [x] `hubvik/owner` — owner screen and alerts (0.23.4). A part of the `hubvik` package since 5.0.0 (D-185)
- [x] `hubvik/learn` — trust scores and usual places (0.23.5). A part of the `hubvik` package since 5.0.0 (D-185)
- [x] `hubvik/enforce` — automatic, temporary nftables blocks (0.23). A part of the `hubvik` package since 5.0.0 (D-185)
- [x] `eval/` harness
  - [x] IoT-23 joiner
  - [x] CICIoT2023 joiner
  - [x] Wilson intervals
  - [x] Ablation
  - [x] Evasion suite
  - [x] IEEE DataPort ARP joiner
  - [x] CICIoMT2024 joiner
  - [ ] 0.6 gate in C10
  - [x] Threshold sweep and PR curves (G7, 3.3)
  - [x] Adaptive adversary suite (G8, 3.3)

### Phases

- [x] Phase 0 — 0.0.1
  - [x] Workspace, lint, types, and pack check
  - [x] Six prototype tests
  - [x] Camera demo
  - [x] Git remote
  - [ ] npm publish
- [x] Phase 1 — 0.1.0
  - [x] `new-destination`
  - [x] `fan-out`
  - [x] `volume-spike`
  - [x] `wrong-time`
  - [x] Epoch windows
  - [x] Baseline version 2, with version 1 import
  - [x] Caps
  - [x] Seven device-class fixtures
- [x] Phase 2 — 0.2.0
  - [x] T1 and T2 detectors
  - [x] Hard rules that report during learning
  - [x] Conntrack adapter
  - [x] Dnsmasq adapter
- [x] Phase 3 — 0.3.0
  - [x] Class priors
  - [x] Incidents
  - [x] Proxyware
  - [x] The rest of the 0.3 catalog
- [x] Phase 4 — 0.4.0
  - [x] TLS metadata
  - [x] Building-protocol writes
  - [x] MQTT and ONVIF
  - [x] Fleet comparison
  - [x] Zeek adapter
  - [x] Suricata adapter
  - [x] OCSF exporter
  - [x] Syslog exporter
  - [x] Webhook exporter
- [x] Phase 5 — 0.5.0
  - [x] WP-0 through WP-8
  - [x] WP-10
  - [x] Event time
  - [x] Learning-quality warnings
  - [x] Anomaly evidence and dedup
  - [x] `identity-change`
  - [x] Checkpoint
  - [x] B20 rows
  - [x] Fuzz
  - [x] Bench on the x86 proxy
  - [ ] Raspberry Pi 4 bench numbers
  - [x] OCSF version option
- [ ] 0.6
  - [x] Evaluation harness in the tree
  - [ ] WP-9 finished (joiners are in; C6.3 gates are not met)
  - [ ] Detector dispositions from ablation decided
  - [ ] C10 gate for 0.6
- [x] 0.7
  - [x] WP-11 memory budget (7-day retained under 100 KB per device)
  - [x] WP-12 shadow mode and canaries
  - [x] WP-13 streaming statistics
  - [x] WP-14 metamorphic suite
  - [x] WP-15 `explain()`
  - [x] WP-16 identity resolution
  - [x] WP-17 feedback and labels
  - [x] WP-18 learning-poisoning guards (`ramp`, `late-family-burst`, `beacon-born-in-learning`)
- [x] 0.8
  - [x] WP-19 `slow-scan`, `jitter-beacon`, `multi-horizon-exfil`
  - [x] WP-20 graph and campaigns
  - [x] WP-21 remaining B21 rows
  - [x] WP-22 rule language
  - [x] Local tag `v1.0.0`
  - [ ] Raspberry Pi 4 bench numbers
- [ ] 0.9
  - [x] WP-23 load shedding and incremental checkpoints
  - [x] WP-24 calibrated confidence, class suggestion, time zones, redaction
  - [x] WP-25 inline sharding, federation, `peer-divergence-federated`
  - [x] WP-26 adapters, exporters, response hints, CLI (UNVERIFIED)
  - [x] Former 1.x rows shipped as Rel 0.9 shadow
  - [x] Full `npm run gate` on the committed tree. Clone of `ac4d8d3`: `npm run gate` and `npm run demo` exited 0. Check 355/355. Coverage 97.08% lines, 84.67% branches. 1,000-device median 6.79 µs, retained 12.01 KB/device. 7-day defaults 8.25 µs and 67.45 KB/device. 7-day `shadow: true` 7.58 µs and 71.27 KB/device. Core unpacked 623684 bytes.
  - [ ] Raspberry Pi 4 bench numbers
- [ ] 0.10 (spec 3.3, before the 0.6 gate: no new detector row)
  - [ ] WP-39 threshold sweep and adaptive adversary (G7, G8)
  - [x] WP-40 context annotations (G3)
  - [x] WP-41 likelihood-ratio fusion and the `alert` event (G1, G2)
  - [x] WP-42 baseline drift monitor (G4)
  - [x] WP-43 tamper-evident audit log (G9)
  - [x] WP-44 asset criticality (G13)
  - [x] WP-45 attack-chain templates (G12)
  - [x] WP-46 peer-group suggestion (G10)
- [ ] 1.1 (spec 3.3, after the 0.6 gate only)
  - [x] WP-47 Bloom filter primitive and half-space trees (G0, G5)
  - [x] WP-48 behavior sequence model (G6)
  - [x] WP-49 flow-shape fingerprints (G11)
  - [ ] WP-50 B22 link-layer and DNS rows
  - [ ] WP-51 B22 OT, application and integrity rows
- [ ] 1.2 (spec 3.4)
  - [x] WP-52 alpha-investing alert gate (H1)
  - [x] WP-53 Hawkes primitive only (H2)
  - [x] WP-54 to WP-58 B23 rows (code landed 2026-10-23 while the 0.6 gate is still open; rows stay shadow)
- [ ] 1.6 (spec 3.7)
  - [x] B24 shadow rows: `dispersed-flood`, `txt-channel`, `inbound-lateral`, `short-lived-cert`
- [ ] 2.0 (spec 3.8)
  - [x] B25 shadow rows: `h2-fanout`, `onion-name`, `proxy-fanin`, `scatter-udp`
- [ ] 1.0
  - [x] MUD input
  - [ ] API freeze
  - [ ] Security review
  - [ ] 0.6 gate met
  - [ ] 30-day pilot on at least one home and one building, with FP per device-day published
  - [ ] One minor release with no API change
- [x] Early shadow detectors (Rel 0.8; they run only when `shadow` selects them)
  - [x] `exploit-probe-http`
  - [x] `young-domain`
  - [x] `ttl-anomaly`
- [x] 1.x detectors shipped as Rel 0.9 shadow (they run only when `shadow` selects them)
  - [x] `day-of-week-drift`
  - [x] `sni-ip-mismatch`
  - [x] `discovery-spoof`
  - [x] `fleet-baseline-poisoning`
  - [x] `mac-randomization-churn`
  - [x] `ot-schedule-drift`
  - [x] `reverse-shell-shape`
  - [x] `llmnr-nbns-poison`
  - [x] `dns-answer-mismatch`

## 0.5 What spec 3.1 adds, and the rule that governs it (2026-10-18)

Spec 3.1 adds **Part F** (advanced engine capabilities) and **B21** (new detectors that run in shadow mode). It does not relax 0.1. The tree is still unmeasured on real traffic, so 3.1 grows the engine's ability to measure, explain, correct and contain alerts, rather than adding more alert sources.

Two blockers are still open from WP-9.8 and WP-9.9. They are listed here as defects so no other work starts ahead of them.

| #   | Defect                                                                                                                                                                                                     | Why it matters                                                                                                                                                                    | Fix (WP)     |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------ |
| D13 | 7-day retained memory is 307.64 KB per device (200 devices, all tiers) against the C4 budget of < 100 KB. WP-9.9 (streaming stats) stopped because one acceptance-test assertion inspects `state.samples`. | The budget is the reason this runs on a gateway. Every Part F feature adds state, so the budget must be met first, with headroom.                                                 | WP-11        |
| D14 | The synthetic ablation found 48 of 51 exercised detectors with zero unique detections. No real dataset has been run.                                                                                       | Unique-detection counts on a synthetic corpus say little either way. They do show that adding detectors without a measurement loop cannot be justified. That loop is F1 plus F11. | WP-12, WP-17 |

**Shadow rule (binding).** Every B21 row ships with `meta.mode: 'shadow'`. A shadow detector emits `shadow-anomaly`, never `anomaly`. It never adds to incidents, campaigns or `alert-storm` counts, and it never reaches an exporter unless the host subscribes to `shadow-anomaly`. A B21 detector moves to `live` only when all three of these hold:

1. An `eval/results/*.json` file shows at least one unique detection.
2. Its false-positive rate is under its C6.3 gate.
3. The human has recorded the decision in `docs/DECISIONS.md`.

Under this rule, B21 rows are measurement instruments, not alert sources, and 0.1 stays honest.

**Budget rule (binding).** The 200-device 7-day retained memory (heap + ArrayBuffers) requirement is 100 KB per device. The CI gate is 20% above the requirement, 120 KB per device. A feature that needs memory gets a cap from options, a `memoryEstimate`, and a bench line in `docs/BENCHMARKS.md`.

**Order rule.** WP-10.1 runs first, then WP-11. WP-11 blocks every later WP. WP-12 (shadow framework) blocks every new detector.

**Early shadow detectors.** `exploit-probe-http`, `young-domain` and `ttl-anomaly` were built ahead of order. They are Rel 0.8. They ship `mode: 'shadow'`. `defaults.enabled` stays true. Whether they run is decided by the `shadow` option below.

**Engine option `shadow` (D-34).** This supersedes the enabled-by-default part of D-19. `createEngine({ shadow })` takes `false`, `true`, or an array of detector ids. The default is `false`.

- `false`: no shadow detector runs, creates state, or appears in `exportBaseline()`.
- `true`: every shadow detector runs.
- an array: only the listed shadow detectors run.
- `detectors[id].enabled`, when it is set, wins over `shadow`.
- `detectors[id].mode: 'live'` promotes that one detector, so it is no longer a shadow detector and it runs.

A shadow detector never alerts a user. Only a pilot reads `shadow-anomaly`, so a default engine does not pay memory or CPU for it. The measured cost of leaving them on was 87.36 KB per device against 67.86 KB with them off (D-34). A pilot that does not opt in collects no shadow evidence, and under the shadow rule above no B21 row can move to `live` without that evidence. The all-tier benign matrix, the multicast-hygiene test, the metamorphic suite, and each shadow detector's own tests pass `shadow: true`. `test/diff` uses `shadow: true`, the setting its golden was captured with, and does not edit the golden.

**Bench budgets.** The requirement is 10 µs and 100 KB per device. The CI gate is always 20% above the requirement: the 1,000-device watching median stays under 12 µs, and the 200-device 7-day retained memory stays under 120 KB per device with default options and with `shadow: true`. The shadow run's median is recorded and is not a gate. A new shadow detector in WP-25 or WP-27 may cost at most 2 KB per device on the 7-day sweep with `shadow: true`. The 64-device sweep on 2026-10-20 put every Rel 0.9 shadow row added after WP-21.5 under that cap. `sni-ip-mismatch` was the largest, at 0.88 KB/device. The rows are in BENCHMARKS.

## 0.6 What spec 3.2 adds: the state of the tree on 2026-10-20

### 0.6.1 Status, stated plainly

- Core is local `1.0.0` with the 0.9 modules on `main`. `spec-coverage` reports 137 rows and 137 detector files. `npm test` passed 355 tests on 2026-10-20.
- A clean clone of `2f75270` ran `npm run gate` on 2026-10-20. It exited 1 because `spec-coverage` cannot open gitignored `docs/SPEC.md` (D25). The bench, coverage, and fuzz figures from that run are in BENCHMARKS under "0.9 tree re-gate". They are the committed tree, not later working-tree edits. A clone of `ac4d8d3` (`git clone --local`, `npm ci`, `npm run gate`, `npm run demo`) exited 0 on both commands. Its figures are in BENCHMARKS under "committed gate, ac4d8d3".
- No dataset result meets C6.3. The briefing quotes about 4.32 false positives per benign device-day on IoT-23 malware captures. That is over 4× the medium gate (< 1 per device per day). No work-package record shows the run that produced it (D17).
- Nothing is pushed or published. No git remote, no npm org, no disclosure email, no trusted-publishing workflow.
- Raspberry Pi 4 numbers do not exist. A person runs that bench.

**3.2 adds no detector row and no new engine capability.** Rule 0.1 still holds: a release whose gate is not met may not add detector rows. 3.2 is the work that makes 0.9 true, makes 0.6 measurable, and makes a first release possible.

### 0.6.2 Defects open on the 0.9 tree

| #   | Defect                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Why it matters                                                                                                        | Fix (WP)                                                                                                                                                                                                                                                           |
| --- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| D15 | `npm run gate` was not run after the engine split, the validate split, and every 0.9 module                                                                                                                                                                                                                                                                                                                                                                                             | Every number in the handoff docs predates the code it describes. A budget may already be broken                       | Closed for the committed tree. A clone of `ac4d8d3` ran `npm run gate` and `npm run demo`; both exited 0. Figures are under "committed gate, ac4d8d3" in BENCHMARKS                                                                                                |
| D16 | Handoff docs contradict the tree: `02-ENGINE.md` describes baseline v2, says bare `flush()` uses `Date.now()`, and says `src/engine/stats/` is unused; `03-DETECTORS.md` lists ten shipped detectors under "Not implemented"; `04-HOW-TO-ADD.md` suggests `identity-change` and a missing `spec-coverage.mjs` as next work; `RUN-STATUS.md` 2b still names the pre-rename error class; `PHASES.md` Phase 0 records a `check-name.mjs hubvik` run on 2026-10-16 that checked `iotwarden` | An agent that reads these builds the wrong thing or re-builds shipped work. A rewritten dated record is false history | WP-29                                                                                                                                                                                                                                                              |
| D17 | The IoT-23 figures in the root README and briefing have no work-package record. WP-9.6 says no capture was on disk                                                                                                                                                                                                                                                                                                                                                                      | Rule "no invented metrics": a number with no recorded run cannot stay in a README                                     | WP-30                                                                                                                                                                                                                                                              |
| D18 | Measured FP rate on IoT-23 malware is ~4.32 per benign device-day against < 1 (medium) and < 1 per week (≥ high)                                                                                                                                                                                                                                                                                                                                                                        | The 0.6 gate, and therefore 1.0, cannot be met without cutting false positives by more than 4×                        | WP-31                                                                                                                                                                                                                                                              |
| D19 | `createShardedEngine` was exported before the F15 done-when was met                                                                                                                                                                                                                                                                                                                                                                                                                     | A public API whose equivalence is unproven can silently drop or duplicate alerts                                      | Closed in this tree by WP-32. Inline shards match one engine (D-37). Workers still throw                                                                                                                                                                           |
| D20 | `RUN-STATUS.md` 1.5d was ticked while BENCHMARKS recorded `multi-horizon-exfil` at 3.88 KB/device on a 16-device sweep                                                                                                                                                                                                                                                                                                                                                                  | Either the tick or the number was wrong                                                                               | Closed by WP-33. The 64-device row is 1.67 KB/device, under 3 KB, and 1.5d stays ticked on that citation                                                                                                                                                           |
| D21 | With `shadow: true` the watching median is 10.38 µs, over the 10 µs x86 line                                                                                                                                                                                                                                                                                                                                                                                                            | A pilot must run `shadow: true` to collect the evidence the shadow rule needs. The pilot runs on the same hardware    | WP-34                                                                                                                                                                                                                                                              |
| D22 | Step 2 quality items 2a, 2b, 2d, 2e, 2g, 2i, 2j and step 8 items 8b, 8f are open: no `HubvikError`, no `docs/ERRORS.md`, no `docs/QUALITY.md`, no `test/types`, coverage ratchet not raised                                                                                                                                                                                                                                                                                             | 1.0 needs an API freeze; an API with undocumented error codes and untested types cannot be frozen                     | WP-35. The working tree raises the coverage gate to 95% lines and 85% branches (97.39% lines, 85.38% branches, 368 tests, no file excluded). The other listed file items are in this tree. A clone of `ac4d8d3` still checks 90/80 until this ratchet is committed |
| D23 | Release blockers: no `repository` / `bugs` / `homepage` in any package, no disclosure email in `SECURITY.md`, no trusted-publishing workflow, no clean-clone gate (9a), no CJS + ESM tarball check (9b)                                                                                                                                                                                                                                                                                 | `guard.mjs --release-check` fails on every one. Nothing can be published                                              | WP-36                                                                                                                                                                                                                                                              |
| D24 | `upload-ratio-shift` and `failed-connection-ratio` keep capped sample rings (Q-open 4). Headroom is 31.87 KB (defaults) and 25.48 KB (`shadow: true`) per device                                                                                                                                                                                                                                                                                                                        | Above the 20 KB trigger in Q-open 4, so no action is due. Recorded so it is checked after every bench                 | WP-28 (check only)                                                                                                                                                                                                                                                 |
| D25 | Clean clone of `2f75270` failed `scripts/spec-coverage.mjs` with `ENOENT` on `docs/SPEC.md` because the root `.gitignore` omitted it. Demo exited 0. No other gate step failed                                                                                                                                                                                                                                                                                                          | The clone gate cannot prove the catalog matches the detector files                                                    | Closed. `docs/SPEC.md` is tracked. A clone of `ac4d8d3` ran the full gate and demo; both exited 0, including `spec-coverage: ok`                                                                                                                                   |

### 0.6.3 Order rule (3.2)

WP-28 runs first and blocks everything else, because every later WP compares against its numbers. WP-29 and WP-30 follow, because they fix what the next agent reads. WP-31 needs a person to run the datasets. WP-32 to WP-36 are independent of each other once WP-28 is green. WP-37 closes 0.9.0. WP-38 is the human-gated path to 0.6 and 1.0.

### 0.6.4 Release targets

| Target                        | Input                                                                                     | Who                                                         |
| ----------------------------- | ----------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| **0.9.0** (local tag)         | WP-28, WP-29, WP-30, WP-32, WP-33, WP-34, WP-35, WP-36, WP-37 green; C10 row 0.9          | Agent, then a person for the Pi bench                       |
| **First npm publish** (0.9.0) | 0.9.0 plus `guard.mjs --release-check` with no blockers; trademark search; npm org; 2FA   | A person, through AUTOPILOT Phase 10                        |
| **0.6 gate** (back-filled)    | WP-31 and WP-38: dataset results files, C6.3 met for every default-on detector            | A person runs datasets; the agent writes the harness output |
| **1.0.0**                     | 0.6 gate, 30-day pilot, API freeze, security review, one minor release with no API change | People; the agent prepares evidence                         |

## 0.7 How AUTOPILOT reads this file (binding from 3.2)

`AUTOPILOT.md` and `scripts/autopilot/guard.mjs` read this file mechanically. These rules keep it readable by them.

1. **Every number a task needs is written here before code.** It goes in the detector row or in a "Defaults shipped in x.y" table. A card's `defaults` must be findable in the SPEC lines its `spec` anchors select (`guard.mjs --verify-spec`).
2. **New or changed numbers carry a PROPOSED D-n mark** until a person approves them. `guard.mjs --approve-spec` refuses while any mark remains. The mark is removed when the person accepts the number, and `docs/DECISIONS.md` records `D-n` as APPROVED.
3. **Headings are stable anchors.** Do not rename a `###` heading that a card may cite. Add a new heading instead.
4. **Dated records are append-only.** `docs/DECISIONS.md` and ADRs get new entries; old entries are never rewritten, including for a rename. A rename is a new ADR and a new entry.
5. **No run record.** How many agents ran, which agent did what, and how long it took are never written to this file or to any tracked file (AUTOPILOT 1a). This file records behavior, numbers, and decisions only.
6. **One version, one commit.** A version's work lands on `main` as one `release: x.y.z` commit through a PR merge (AUTOPILOT Phases 9–10). This file's C10 row for that version is updated in the same commit.
7. **A green local gate continues.** When `npm run gate` exits 0 on the release tree, the `release: x.y.z` commit, the push of `release/<x.y.z>` and tag `v<x.y.z>`, and the later merge into main happen without asking. `npm publish` and `npm login` still never run in the terminal. The tag starts the GitHub workflow, which publishes. If the npm website shows the version as staged, the person clicks Approve there. That click is not a stop.

## 0.8 What spec 3.3 adds, and the rule that governs it (2026-10-21)

3.3 does not relax 0.1. The tree is still unmeasured on real traffic, the IoT-23 medium FP rate is about 4× its gate (D18), and the synthetic ablation shows most detectors add no unique detection (D14). The weakest part of this package is not its detector count (137). It is that no detector has been shown to beat its false-positive gate. 3.3 is therefore ordered by what lowers false positives and raises evidence quality first, and by what adds signal only after the 0.6 gate.

### 0.8.1 Three groups, three gates

| Group                               | Sections                               | May start                        | Why                                                                                                                       |
| ----------------------------------- | -------------------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| **A. FP reduction and measurement** | G1, G2, G3, G4, G7, G8, G13            | After WP-28 is green             | Adds no detector row. Directly serves WP-31 (D18) and the 0.6 gate                                                        |
| **B. Integrity and correlation**    | G9, G10, G12                           | After WP-28 is green             | Adds no detector row. Makes existing incident, fleet and feedback logic trustworthy and usable without host configuration |
| **C. New signal sources**           | G0 (Bloom), G5, G6, G11, every B22 row | Only after C10 row 0.6 is ticked | Rule 0.1. Every new detector ships `mode: 'shadow'` and follows the 0.5 shadow rule unchanged                             |

An agent that is asked to start any group C item while C10 row 0.6 is unticked writes the request in `docs/QUESTIONS.md` and stops.

### 0.8.2 Numbers, budget and success metric

- **Numbers.** D-45 to D-84, and the CPU cap D-85, were approved on 2026-10-21 as starting values. G1 fitting may revise them through a new D-n. D-44 stays the shadow-median gate and is not reused. `guard.mjs --approve-spec` still refuses a square-bracket PROPOSED mark (0.7 rule 2).
- **Budget.** The 0.5 budget rule is unchanged. Group A and B features that default on must fit inside the 100 KB per device on the 200-device 7-day line with headroom of at least 20 KB (D24 trigger). Engine-wide state (models, filters, audit log, templates) is reported on its own BENCHMARKS line, with the caps given in each G section. Each new B22 row may cost at most 2 KB per device on the 7-day sweep with `shadow: true`, the same cap as Rel 0.9 shadow rows.
- **CPU.** No group A or B feature may raise the 1,000-device watching median by more than 0.5 µs on x86 with default options (D-85).
- **Success metric for 3.3.** Not the detector count. The metric is the IoT-23 medium FP rate per benign device-day, with its Wilson interval, measured at the **alert** level (G2) and the **anomaly** level (C6.2), before and after group A, at equal or better labeled detection. `eval/results/fp-reduction.md` carries both numbers and is produced by WP-41.

### 0.8.3 Order rule (3.3)

WP-39 (measurement) runs first in 3.3, because every group A proposal is judged with it. WP-40 to WP-46 follow in order; WP-41 needs WP-40 because annotations change what scoring sees. WP-47 to WP-51 are blocked until C10 row 0.6 is ticked. None of WP-39 to WP-51 may start before WP-28 is green.

## 0.9 What spec 3.4 adds, and the rule that governs it (2026-10-23)

3.4 does not relax 0.1 or 0.8. Core is `1.0.0`. The 0.6 gate is open. The IoT-23 medium false-positive rate is still about 4.32 per benign device-day (D18). The B22 files are in the tree except `dictionary-dga` (Q-23). Adding another live detector does not fix that rate.

The next version is **1.2.0**. It is a minor bump: new options, no change to an existing call, and every new option defaults off so the anomalies that fire today stay the same. C10 row 1.1 stays the B22 release. 1.2 does not replace it.

### 0.9.1 Two groups

| Group                      | Sections                               | May start                            | Why                                                                        |
| -------------------------- | -------------------------------------- | ------------------------------------ | -------------------------------------------------------------------------- |
| **A. Sequential evidence** | H1, H2 (the primitive only)            | Now. WP-28 is green. No detector row | Serves D18 on the alert path. Does not change a detector threshold         |
| **C. New signal sources**  | B23, including the detector face of H2 | Only after C10 row 0.6 is ticked     | Rule 0.1. Every row ships `mode: 'shadow'` and follows the 0.5 shadow rule |

An agent asked to start a B23 row while C10 row 0.6 is unticked writes the request in `docs/QUESTIONS.md` and stops.

### 0.9.2 Numbers

D-112 and D-87 to D-94 are `[PROPOSED]`. The implementation that is in the tree uses these values so the tests have a fixed target. Those marks do not stop a release. The Approve button on the npm website is not a step in Cursor.

- **Budget.** H1 state is one number and a 64-entry ring per device that has had a live anomaly since UTC midnight. H2, when a future row uses it, is at most 32 timestamps per tracked series and must stay inside the 2 KB shadow cap. Neither may raise the 1,000-device watching median by more than 0.5 µs with the option left off (D-85). With `fdr: true` the median is recorded and is not a new gate.
- **Success metric.** Not a new detector count. The metric is alerts per benign device-day against anomalies per benign device-day, on the same capture, with `fdr: false` and `fdr: true`. WP-31 still owns the C6.3 gate. H1 does not tune a detector.

### 0.9.3 Order

WP-52 (H1) and WP-53 (H2 primitive) may run before the 0.6 gate. WP-54 to WP-58 wait.

## 0.10 What spec 3.5 adds (2026-10-24)

3.5 does not relax 0.1. It adds no detector row. Core is `1.4.0`. The new behavior is a join between logs the host already has, and sensor fields the catalog already reads.

### 0.10.1 `correlate`

`createEngine({ correlate: false })`. Default `false` (D-95 `[PROPOSED]`). Any other value throws `MUST_BE_A_BOOLEAN`.

While `false`, events are unchanged and the checkpoint has no `correlate` key.

While `true`:

- A `dns` event stores `qname` under `uid`. A `tls` event stores `sni` under `uid` only when that id has no DNS name yet. A later DNS name replaces a TLS name. A second DNS name does not replace the first (D-98 `[PROPOSED]`).
- A `flow` with the same `uid` and no `dstName` receives the stored name. If `dst` is still the destination IP, it becomes that name too.
- The table is engine-wide, cap 4,096 ids, oldest dropped (D-96 `[PROPOSED]`). A row older than 120,000 ms is dropped when it is read (D-97 `[PROPOSED]`). A row at exactly 120,000 ms is kept.
- `checkpoint()` stores the table when it is not empty. `restore` on an engine with `correlate: true` rejects a malformed table with `CHECKPOINT_CORRELATE_IS_INVALID` and rejects `__proto__`, `constructor`, and `prototype`. An engine with `correlate: false` ignores the key.
- `exportBaseline()` does not include the table.
- `uid` is a string of 1 to 64 characters. Any other value is `FIELD_DROPPED`.

### 0.10.2 Sensor fields

`@hubvik/adapter-zeek` 0.2.0 and `@hubvik/adapter-suricata-eve` 0.2.0 emit the fields above. `bytesOut` is the device's bytes. An inbound flow swaps the initiator and responder counters. `tcpOutcome` comes from Zeek `conn_state` or from Suricata `flow.state` and `tcp.rst`. Direction comes from Zeek `local_orig` / `local_resp`, otherwise from private addresses. The Zeek join key is `uid`. The Suricata join key is `flow_id`.

**Done when.** With `correlate: false`, a DNS event and a flow that share a `uid` do not fire `cloud-storage-exfil`. With `correlate: true`, they do. The cap test holds 4,096 ids. The age test is silent at 120,001 ms and fires at 120,000 ms. A Zeek `conn` log with three failed inbound attempts and one established session fires `port-knock`.

## 0.11 What spec 3.6 adds (2026-10-24)

3.6 does not relax 0.1. It adds no detector row. Core is `1.5.0`. The new behavior is the gateway's own conntrack line, which 0.10 left to Zeek and Suricata.

### 0.11.1 Conntrack

`@hubvik/adapter-conntrack` 0.3.0. The first `src`/`dst` pair is the original direction. The second pair is the reply.

- With no `direction` function, a private address chooses `out`, `in`, or `lan` (D-99 `[PROPOSED]`). An explicit `direction` function still wins, and `device` is then called with the original source.
- `bytesOut` is the device's bytes. An inbound flow swaps the original and reply counters (D-100 `[PROPOSED]`).
- TCP `ESTABLISHED`, `FIN_WAIT`, `CLOSE_WAIT`, `LAST_ACK`, and `TIME_WAIT` are `tcpOutcome: 'established'`. `SYN_SENT`, `SYN_RECV`, `SYN_SENT2`, `NONE`, `LISTEN`, `[UNREPLIED]`, and `CLOSE` with no reply packets are `no-response` (D-101 `[PROPOSED]`). UDP omits `tcpOutcome`. Conntrack has no rejected state.

**Done when.** The existing established line still reports `bytesOut` 1200 and now also `bytesIn` 9000. An inbound `SYN_SENT` is `no-response` with the device on the private address. Three silent inbound ports and one `ESTABLISHED` session fire shadow `port-knock`. Passing `direction` keeps that direction.

## 0.12 What spec 3.7 adds (2026-10-25)

3.7 does not relax 0.1. Core is `1.6.0`. Four new rows ship `mode: 'shadow'`. A default engine does not run them, so the anomalies that fire today stay the same. C10 row 0.6 is still open. Each row costs at most 2 KB per device on the 7-day `shadow: true` sweep, the same cap as the Rel 0.9 shadow rows. None of them blocks traffic. D-102 to D-106 are `[PROPOSED]`.

### 0.12.1 Four shadow rows

The behavior is B24. `tls.cert.notBefore` is kept when it is a finite number, the same rule `notAfter` already uses (D-106 `[PROPOSED]`). A string or any other value is dropped and the rest of the certificate stays.

**Done when.** With `shadow: false`, none of the four ids emits `shadow-anomaly`. With `shadow: true`, each row fires on its attack, stays silent one step outside its threshold, stays silent on one 14-day benign pass per simulated class, rejects an over-cap import and a `constructor` key, and restores through `exportBaseline` / `importBaseline`.

## 0.13 What spec 3.8 adds (2026-10-25)

3.8 does not relax 0.1. Core is `2.0.1`. Four new rows ship `mode: 'shadow'`. A default engine does not run them, so the anomalies that fire today stay the same. The call surface is unchanged from 1.6.0. C10 row 0.6 is still open. Each row costs at most 2 KB per device on the 7-day `shadow: true` sweep. None of them blocks traffic. D-107 to D-110 are `[PROPOSED]`.

### 0.13.1 Four shadow rows

The behavior is B25. These are the 2026 behaviors the catalog does not already report. `blockchain-c2`, `adb-exposure`, `tor-or-proxy`, `browser-mimic`, `p2p-pattern`, and `dispersed-flood` stay as they are.

**Done when.** With `shadow: false`, none of the four ids emits `shadow-anomaly` or `anomaly`. With `shadow: true`, each row fires on its attack, stays silent one step outside its threshold, stays silent on one 14-day benign pass per simulated class, rejects an over-cap import and a `constructor` key, and restores through `exportBaseline` / `importBaseline`. None fires during learning.

## 0.14 Report helpers (2.2.0)

Core is `2.2.0`. No new detector row. No threshold change. The live anomaly stream of a default engine stays the 1.6.0 stream.

- `digest(sinceTs)` returns `{ sinceTs, devices: [{ device, count, text }] }` for live anomalies with `ts >= sinceTs`. `sinceTs` must be a finite number. A bad value throws `DIGEST_SINCE_IS_INVALID`. Each device keeps at most 20 sentences. A sentence is the detector id, `actual`, `expected`, and a destination when `data` already has one.
- `exportDecisions()` returns a JSON string `{ decisions: [...] }` with `device`, `detector`, `ts`, `confidence`, `destination`, and `fingerprint`. The function does not open a socket.
- Both read a ring capped by `explainCap` (default 1,000). The ring is not written into the baseline or the checkpoint.
- `inventory()` lists seen devices: `lastSeen`, the class from `setDeviceClass` or null, identity-table addresses for that MAC (at most 16), ports from `new-port` state (at most 32), protocols from `new-protocol` state (at most 16), and app names `mqtt`, `ot`, `rtsp`, `onvif` when those detectors already hold state. `suggestions` is present only when `classSuggest` is on. The engine still does not call `setDeviceClass`.
- `@hubvik/indicators-file` parses a host-local file into `loadIndicators` rows. Cap 100,000. No bundled rows.
- `@hubvik/mud` parses RFC 8520 JSON into `{ allows }` of at most 64 rows for `loadMud`. It does not install an ACL.

**Done when.** `digest` and `exportDecisions` follow the ring cap, reject a non-finite `sinceTs`, and include a sharded merge. `inventory` does not assign a class. Both new packages reject `__proto__` and do not reference `child_process`.

## 0.15 Report readers (2.3.0)

Core is `2.3.0`. No new detector row. No threshold change. The live anomaly stream of a default engine stays the 1.6.0 stream. `responseHints` stays off.

- `counts(sinceTs)` returns `{ sinceTs, detectors: [{ detector, count, devices }] }` from the same ring as `digest`. `devices` is the number of distinct device ids. A non-finite `sinceTs` throws `COUNTS_SINCE_IS_INVALID`.
- `hints(sinceTs)` returns hint rows already stored on those anomalies: `action`, `target`, `reversible: true`, and `minConfidence`. At most 4 hints are kept per anomaly. The actions are the F16 set. A non-finite `sinceTs` throws `HINTS_SINCE_IS_INVALID`. The call does not apply a hint. With `responseHints` left off, `hints` is empty.
- `noisy()` returns detectors whose `stats().precision` row already has `fpRate > 0.5` and `n >= 10`. It does not warn again and does not change a threshold.
- `quiet(now, quietMs)` returns seen devices whose `lastTs` is at least `quietMs` before `now`. A non-finite `now` throws `QUIET_NOW_IS_INVALID`. A non-finite or negative `quietMs` throws `QUIET_MS_IS_INVALID`. The call does not emit `went-silent`.
- A sharded engine merges the rings, the feedback rows, and the later `lastSeen` before applying `quietMs`.
- `@hubvik/trail` 0.1.0 parses a local one-host-per-line file into `loadIndicators` rows. Cap 100,000. No bundled hosts.
- `@hubvik/decisions-file` 0.1.0 parses a local decisions file into `loadIndicators` rows. `scope` `Ip`, `Range`, and `Domain` become indicator types. A ban type is not copied and is not applied. `duration` needs a finite `now`. Cap 100,000.
- `@hubvik/rules-file` 0.1.0 reads a local JSON array for `loadRules`. Cap 256. A key named `regex`, `regexp`, or `pcre` throws. `loadRules` still validates the rows.
- `@hubvik/cli` 0.1.2 adds a sentences list to the HTML report, and hint lines when the JSONL already has `response`. Inline CSS. No script fetch.

**Done when.** The four engine calls reject bad numbers, do not emit an anomaly, and merge on a sharded engine. The three packages reject `__proto__` and do not reference `child_process`. The HTML report has no `<script`.

## 0.16 Attack readers (3.0.1)

Core is `3.0.1`. No new detector row. No threshold change. The live anomaly stream of a default engine stays the 1.6.0 stream.

- `attacks(sinceTs)` reads the report ring. For each device it returns `count`, `firstTs`, `lastTs`, up to 16 detector ids, the kill-chain stages from `stages.json` in the order they were first seen, and up to 8 technique ids from `attack-map.json`. `progressing` is true when that device has two or more stages. A non-finite `sinceTs` throws `ATTACKS_SINCE_IS_INVALID`.
- `waves(sinceTs)` returns detectors that already fired on at least 3 distinct devices. Three is the device count `campaigns.js` already uses before it opens a campaign. Each row has `detector`, `stage` or null, `devices`, and `count`. A non-finite `sinceTs` throws `WAVES_SINCE_IS_INVALID`.
- `openIncidents(now)` returns incidents already stored on a device whose `lastTs` is inside `incidentWindowMs` of `now` (default 30 minutes, unchanged). The score and severity are the values the incident already has. A non-finite `now` throws `OPEN_INCIDENTS_NOW_IS_INVALID`. The call does not emit `incident`.
- A sharded engine merges the rings for `attacks` and `waves`, and keeps the later `lastTs` when the same device has an open incident on more than one shard.

**Done when.** The three calls reject a bad number, do not emit an anomaly, and a device with both `recon` and `c2` is `progressing`. A detector on two devices is not a wave. A detector on three devices is.

## 0.17 Where it went (3.1.0)

Core is `3.1.0`. No new detector row. No threshold change. The live anomaly stream of a default engine stays the 1.6.0 stream. `campaigns` stays off unless the host sets it. Shadow detectors stay off unless `shadow` selects them.

- `attacks(sinceTs)` also returns `destinations`: up to 8 distinct destinations already stored on the report ring, in first-seen order. A missing destination is skipped.
- `shadow(sinceTs)` reads a second ring. Each shadow anomaly, including a canary copy, is stored with the same fields as a live report row. The ring is capped by `explainCap`, separately from the live ring, and is not in the baseline or the checkpoint. The return value has the same shape as `attacks`. A non-finite `sinceTs` throws `SHADOW_SINCE_IS_INVALID`. The call does not emit `shadow-anomaly` and does not promote a detector.
- `campaigns(now)` returns campaigns already stored whose `lastTs` is inside `incidentWindowMs` of `now` (default 30 minutes, unchanged). Each row has `id`, `devices` (at most 64), `edges` (at most 64), `stages`, `score`, `severity`, `firstTs`, and `lastTs`. The score is not recomputed. A non-finite `now` throws `CAMPAIGNS_NOW_IS_INVALID`. The call does not emit `campaign`. With `campaigns` left off, the list is empty.
- A sharded engine merges the shadow rings. The same device set on two shards keeps the campaign with the later `lastTs`.
- `@hubvik/cli` 0.1.3 adds Destinations, Campaigns, and Shadow headings to the HTML report when the JSONL already contains them. At most 20 rows each. Inline CSS. No script.

**Done when.** `attacks` keeps at most 8 destinations. A shadow ring of cap 2 keeps the two newest shadow rows and those rows are absent from `attacks`. `campaigns` rejects a bad `now`, does not emit, and drops a campaign whose `lastTs` is outside the incident window. The HTML report has no `<script`.

## 0.18 One read (3.2.0)

Core is `3.2.0`. No new detector row. No threshold change. The live anomaly stream of a default engine stays the 1.6.0 stream.

- `overview(now, sinceTs)` returns the arrays already produced by `attacks`, `waves`, `openIncidents`, `campaigns`, `shadow`, and `counts`. `sinceTs` left out is 0. A non-finite `now` throws `OVERVIEW_NOW_IS_INVALID`. A non-finite `sinceTs` throws `OVERVIEW_SINCE_IS_INVALID`. The call does not emit.
- A sharded engine uses the same merges as those six calls.
- The detector catalog lives in `docs/features.md`. `scripts/spec-coverage.mjs` rewrites only the section between the detectors markers.

**Done when.** `overview` matches `attacks` for a device that is `progressing`, does not emit, rejects a bad `now`, and on a sharded engine returns one row per shard that already fired.

---

## 0.19 Record of deviations (2026-10-31)

These notes record what the tree contains while a gate or a question is still open. They do not change the rule text in 0.1, 0.8.1, 0.9.1, or 0.5. C10 rows 1.1, 1.2, 1.6, and 2.0.1 stay unticked: their gates are not met. The detector files for those rows are in the tree.

- Q-34. B22, B23, B24, and B25 rows were built while C10 row 0.6 is open. B22 shipped in 1.0.0 (`dhcp-route-injection`, `wpad-hijack`, `ra-flood`, `karma-responder`, `cname-cloak`, `ja4-churn`, `lan-first-seen-domain`, `multivariate-outlier`, `sequence-surprise`, `flow-shape-change`, `dormant-reactivation`, `firmware-size-divergence`, `stun-turn-relay`, `port-knock`, `bacnet-bbmd-write`, `modbus-unit-sweep`, `mqtt-retained-command`, `rtsp-new-viewer`, `suppression-abuse`) and `dictionary-dga` shipped in 1.3.1. B23 shipped in 1.3.1 (`graph-contagion`, `doh-bypass`, `spectral-beacon`, `modbus-address-sweep`, `mqtt-will-takeover`). B24 shipped in 1.6.0 (`dispersed-flood`, `txt-channel`, `inbound-lateral`, `short-lived-cert`). B25 shipped in 2.0.1 (`h2-fanout`, `onion-name`, `proxy-fanin`, `scatter-udp`).
- Q-33. `dictionary-dga` and `packages/core/src/data/words.json` shipped in 1.3.1 while Q-23 is open.
- Q-32. npm dist-tag `latest` is 3.2.0, viewed 2026-10-31. D-41 says publish with tag `next` until 1.0.
- Q-36. `hubvik` 3.2.0 is on npm while Q-14 is open and the release check lists a missing disclosure email as a blocker. `packages/core/SECURITY.md` has no disclosure email.
- Q-35. The bogon-destination severity decision used the same IoT-23 malware capture the false-positive rate is measured on.

## 0.20 Roadmap 3.3.0 to 5.0.0 (3.3.0, 3.4.0, and 3.5.0 are built)

3.3.0, 3.4.0, 3.5.0, the 4.0.0 household reads, the 4.1.0 past reads, the 4.2.0 sketches, the 4.3.0 setup plan, the 4.4.0 signed attestation, the 4.5.0 household record, the 4.6.0 hint fix, and the 5.0.0 single package are in this tree. The twenty 0.21 detector names are not. This section adds no detector row. Rule 0.1 and the detector freeze stay in force: no new detector file until C10 row 0.6 is ticked.

The goal is to make hubvik proven and useful, not larger. Evidence comes first (3.3.0). Noise and explanation come next (3.4.0). 3.5.0 is one item, J9 (WP-69): a coverage map, a pipeline self-test, a lock-readiness score, and a host-supplied signed device-model pack. The pack is off unless the host loads it. The package ships no model file, because there is no pilot corpus. 3.5.0 does not wait for the 30-day pilot (D-147). Families stay opt-in until that pilot. The score is 100 or 0 (D-159). Partial weights are not used. The pack does not add a detector row (D-156). The current tree is 5.0.0 (D-185). The twenty 0.21 detector names stay unfiled until C10 row 0.6 is ticked. Each npm tag is one large release. Work that belongs in a version stays in that version. It does not become the next version number (D-158).

No sentence here is a detection rate or a false-positive rate. Targets below are behavior. They are not measurements.

| Version | Work packages          | Gate                                                                                                 | Depends on                         |
| ------- | ---------------------- | ---------------------------------------------------------------------------------------------------- | ---------------------------------- |
| 3.3.0   | WP-61 to WP-65 (J1–J5) | J1–J5 built; a scorecard committed for every existing results file; `npm run gate` green; D-85 holds | the current tree. No detector rows |
| 3.4.0   | WP-66 to WP-68 (J6–J8) | the 3.3.0 gate met; J6–J8 built; benign-matrix incident counts recorded in BENCHMARKS                | 3.3.0                              |
| 3.5.0   | WP-69 (J9)             | the 3.4.0 gate met; J9 done-when met                                                                 | 3.4.0                              |
| 4.0.0   | 0.21                   | the 3.5.0 gate met; 0.6 ticked before any new detector file                                          | 3.5.0                              |
| 4.1.0   | 0.22                   | the 4.0.0 gate met                                                                                   | 4.0.0                              |
| 4.2.0   | 0.22                   | the 4.1.0 gate met                                                                                   | 4.1.0                              |
| 4.3.0   | 0.22                   | the 4.2.0 gate met                                                                                   | 4.2.0                              |
| 4.4.0   | 0.22                   | the 4.3.0 gate met                                                                                   | 4.3.0                              |
| 4.5.0   | 0.22                   | the 4.4.0 gate met                                                                                   | 4.4.0                              |
| 4.6.0   | 0.23                   | the 4.5.0 gate met                                                                                   | 4.5.0                              |
| 5.0.0   | 0.23                   | the 4.6.0 gate met                                                                                   | 4.6.0                              |

Part J specifies 3.3.0 through 3.5.0. Section 0.21 is the next release, 4.0.0. Section 0.22 is the planned majors after it (D-161). The signed model pack is part of J9 (D-156). A new detector file still waits until C10 row 0.6 is ticked.

## 0.21 One later release, 4.0.0

4.0.0 comes after 3.5.0. It is one npm tag. The four household reads below are in this tree. A new detector file is still forbidden until C10 row 0.6 is ticked. Until that tick, the twenty names below are behavior only. They are not files in this tag. Every new row ships as shadow. It emits `shadow-anomaly` and does not page. Numeric thresholds are not set. A person records each number as a D-n before a file is written (D-155, D-157). No sentence in this section is a detection rate. Coverage does not yet add a Matter, Thread, camera, or voice line beyond the technique map it already had.

The library still only reports. It does not block, drop, or rewrite traffic. It does not call `lock()`. Signed device-model packs stay in J9.

`coverage` treats Matter and Thread as their own inputs when those events have been seen, and says so when they have not. It says when a camera or voice class has no learned destinations yet. The class file does not add a destination by itself.

### Home control plane

- `matter-fabric-join`. A device joins a Matter fabric that was not learned for that device.
- `thread-network-change`. A Thread network name, channel, or border router changes from the learned set.
- `mdns-name-takeover`. A local name that a device already owned starts answering from a new address.
- `local-control-relay`. A device that never opened a control port starts accepting one from the LAN.

### Cameras and voice

- `camera-talkback-new`. A camera opens a new outbound talkback or two-way stream to a destination that was not learned.
- `onvif-user-add`. An ONVIF user or credential is created. `onvif-config-change` stays the row for other settings.
- `voice-stream-new`. A voice assistant holds a long stream to a destination that was not learned.
- `doorbell-clip-burst`. A doorbell uploads many clips in one window to a destination that was not learned.

### Power and presence

The host may pass a presence hint, `home` or `away`. Rows that need the hint stay silent when the hint is absent. The library does not decide that the house is empty.

- `plug-duty-change`. A plug's on-time in a day moves far from its learned day.
- `occupancy-dark-traffic`. While the hint is `away`, a device that is usually quiet keeps talking to the WAN.
- `sensor-silent-while-peers-talk`. A sensor stays silent while the other sensors of the same class keep reporting.
- `hvac-call-spike`. An HVAC controller calls for heat or cool far more often than its learned hour.

### One campaign on many devices

Per-device anomalies stay. A fleet incident is extra, capped, and off unless the host asks for it. `families` still defaults to false.

- `shared-new-destination`. Several devices each make a first contact to the same new public destination in one window.
- `synchronized-outbound`. Several devices start a matching outbound flow within one window.
- `fleet-resolver-change`. Several devices start using a resolver that none of them had learned.
- `repeated-failure-then-success`. A device fails the same public destination several times and then completes a session.

### Updates and recovery

- `firmware-skipped`. A device class that used to update on a learned cadence goes silent on that update destination.
- `update-rollback`. An update fetch is smaller than the learned image, or the version string goes backward.
- `reboot-connection-burst`. After a DHCP renewal that looks like a boot, the device opens many new destinations at once.
- `crash-loop-outbound`. The device repeats a short outbound session to the same destination many times in one window.

`selftest` gains one scenario for each row in this section. J9 already names 7 scenarios, and this section names 20 rows. The scenario cap stays D-136, which is 16, until a person raises it. The full list does not fit until that cap is raised.

### Household screen

The developer's app is the screen the household sees. 4.0.0 adds four reads so that app can show the whole house first. The reads do not detect, do not emit, and do not block. They describe facts the engine has already stored. A list in these reads is capped by `explainCap`. The default is 1000, the same cap `digest` already uses. When `quietMs` is omitted, quiet rows are empty. A wave on the timeline is the report-ring time when a detector first reaches three devices, the same bar `waves()` already uses. That ring is not in the checkpoint.

- `house(now)`. One object for the gateway. It includes the `overview(now)` summary, `inventory()`, one `digest` sentence per device, and which devices `quiet` would list. Each device also carries its class suggestion, whether it is learning or watching, when it was last seen, the open incident if one is open, the advice sentence already stored for the top detector of that incident, and lock readiness. The house also includes a blind list from `coverage()`: one line for each behavior the logs on this gateway cannot see.
- `attention(now)`. The open items, highest stored severity first. Each item has the device, the digest sentence, and the advice sentence. This is the top of the screen.
- `timeline(sinceTs)`. The house in time order: a device first seen, an incident opened, a wave started, a device gone quiet. The same facts `digest` and `overview` already hold.
- `changes(sinceTs)`. What is different since `sinceTs`: devices first seen, incidents opened, incidents closed, devices gone quiet.

The engine still does not assign a class, call `lock()`, or decide that the house is empty. The app draws the page.

### Gate

The 3.5.0 gate has passed. No new detector row is live. D-85 is unchanged. `house`, `attention`, `timeline`, and `changes` are in this tree, and each read leaves the anomaly stream unchanged. The twenty names above stay unfiled. The self-test cap stays 16.

## 0.22 Planned majors after 4.0.0

4.1.0, 4.2.0, 4.3.0, 4.4.0, and 4.5.0 are in this tree. None adds a detector file before C10 row 0.6 is ticked. None claims a detection rate. The library still only reports.

### 4.1.0 Ask the past

These reads are in this tree. They do not emit on the live engine. The library does not keep a second copy of the traffic and does not open a file.

- `at(device, ts, opts)` returns the device as the checkpoint knew it at that time: mode, class suggestion, destinations, families, ports, lock readiness, and any open incident. Leave `opts` out and the source is `checkpoint`. That throws `AT_LOG_IS_REQUIRED` when the device's last event is after `ts`. Pass `opts.log` and, when the host still has an earlier checkpoint, `opts.checkpoint`. The source is then `checkpoint+log`.
- `diffBaseline(before, after)` lists destinations, families, ports, and class suggestions that appeared or disappeared. Those lists are the ones already stored in a baseline.
- `without(device, destination, events)` replays `events` on a throwaway copy of the live baseline, then again with that destination already learned. It lists the alerts that fired only on the first copy. The live engine is not fed.
- `story(incidentId)` fills one fixed paragraph from the incident already stored. The same inputs produce the same paragraph. There is no model and no network call.
- `drill()` copies the live baseline onto a throwaway engine, runs the canned attacks, and returns fired and blind per scenario. The live engine emits nothing from the drill.
- A `volume-mounted` or `file-fetched` event carries the `name` the host already has. `story` names the earliest such fact for that device at or before the incident. The library does not open the file. These events do not run a detector.

### 4.2.0 Many houses, sketches only

These reads are in this tree. They do not emit on the live engine. A sketch is not a raw flow: no device id, address, port, or byte count.

- `exportSketch({ key, gatewayId, fields, bucketMs })` signs one sketch for the UTC day of the watermark. The HMAC is the baseline construction: HMAC-SHA256 over the canonical body. `fields` is the host's granularity, each name one of `families`, `resolvers`, `updates`, or `beacons`. Families, resolvers, and update-host families are names already stored. `beacons` requires `bucketMs`, and each stored beacon gap is `floor(lastGap / bucketMs)`. There is no default bucket.
- `importSketches(list, { verify, cap })` stores sketches whose signature matches. A bad signature, a future day, or a sketch older than the 7-day federated window is skipped and that row changes nothing. `cap` is required. This section sets no default. A book larger than `cap` throws and leaves the previous book in place.
- `fleet()` stays `{ on: false, rows: [] }` until the host calls `fleet({ on: true })`. With fewer than 3 peer gateways, the same bar `peer-divergence-federated` already uses, the rows stay empty. No new ratio is introduced.
- A row is presence across yesterday and today. `rare-here-rare-peers`: the name is on this gateway both days and on no peer today. `new-here-common-peers`: the name is on this gateway today, not yesterday, and on every peer today. `overlap-absent-yesterday`: the name is on every peer today and on no peer yesterday. Yesterday must have at least one peer sketch.
- `exportAllowSketch({ key, updates })` signs update-host families the host already listed. `importAllowSketch` drops a bad signature and leaves the previous list in place. An allowed update family is left out of the update rows.

### 4.3.0 The install proves what this host can see

`doctor(sample)` is in this tree. It does not emit on the live engine. The sample is JSONL or an array of events the host already has. A line that is not JSON is skipped. A key named `__proto__`, `constructor`, or `prototype` is skipped (D-166).

- It names the event types that sample contained.
- It lists each 4.0.0 behavior those types still leave blind, with the reason. A behavior is blind when the sample has none of the event fields that behavior reads. `thread-network-change` stays blind: no event type carries a Thread network name, channel, or border router. `occupancy-dark-traffic` stays blind unless the sample has a flow or a summary and a presence hint `away`. The library does not decide that the house is empty.
- It returns the smallest adapter set and one options object. The set is the fewest shipped adapters that emit the sample's covered types. A tie prefers fewer extra types, then the lexicographically first names. A type no adapter emits does not add an adapter. The options object is `{ tiers, classSuggest: true }` for the tiers those types use. `learnMs` stays the engine default.
- It runs that plan on a throwaway engine over the sample and attaches `coverage`.
- Each device that received a class suggestion includes that suggestion, the ports, the stored names, and the hour bucket that produced it. `assigned` is null. The engine does not call `setDeviceClass`.
- A later call with more logs returns a new plan when a new event type is present. Nothing is stored.

### 4.4.0 A signed attestation

`attest({ key, bench })` is in this tree (D-167). It does not emit on the live engine. It runs the canned self-test on a throwaway engine built with the same options. `selftest()` still returns the array it returned in 3.5.0.

- The document is `{ v: 1, engine, optionsHash, coverage, scenarios, bench, sig }`. `engine` is this package version. `optionsHash` is SHA-256 over the canonical options object, the same canonical form the baseline HMAC uses. `coverage` is the summary `coverage()` already returns: `live`, `shadowOnly`, and `blind`. A canned scenario is `fired` when every expected detector fired, and `blind` otherwise. `fired` lists the expected detectors that fired.
- `bench` is the lines the caller already measured. The library copies them. It does not time `feed()` and it does not invent a measurement.
- The document is signed with the baseline HMAC: HMAC-SHA256 over the canonical body, `sig` removed. `verifyAttestation(doc, key)` checks that signature and that `optionsHash` is 64 lowercase hex characters inside the signed body. A field named `detectionRate`, `detection-rate`, or `detection_rate` fails the check.
- The same events and the same options produce the same fired and blind lists.
- The document has no detection-rate field.

### 4.5.0 The household record

These reads and writes are in this tree (D-168). They do not emit on the live engine. The library does not invent rooms, does not assign a class, and does not decide that the house is empty. No new detector row.

- `setDisplayName(device, name)` stores the host's name. `name` is a string of 1 to `maxString` characters, or `null` to clear it. `setHouseholdGroup(device, group)` stores the host's group the same way. Household group is a separate field from `peerGroup`. Neither call assigns a class. A missing device is created, the same way `setPeerGroup` already does. `__proto__`, `constructor`, and `prototype` are rejected as a device id, a name, or a group.
- `house`, `attention`, `timeline`, and `changes` return `name` and `group` when the host set them, and `null` otherwise.
- The checkpoint and the baseline store a capped household event log: `device-seen`, `incident-opened`, and `wave-started`. `device-quiet` is recomputed from `lastTs`, which the checkpoint already stores. Open incidents are stored on the device progress so `attention` survives `restore`. The cap option is `householdCap`. When it is omitted, the cap is `explainCap`, which defaults to 1000. The oldest event leaves when the log is full. An import larger than the cap throws and leaves the previous book in place.
- After `restore`, `timeline` and `attention` match the screen from before the restart, including wave rows.
- `acknowledge(incidentId)` marks that incident handled. The ack lives in the checkpoint and the baseline. An acknowledged item leaves `attention` and stays on `timeline` with `acknowledged: true`. Existing `ack(anomalyId)` is unchanged.
- `mark()` stores the current watermark as the screen's last look. The mark lives in the checkpoint and the baseline. `changes()` with no `sinceTs` uses that mark. `changes()` with no mark throws `CHANGES_MARK_IS_REQUIRED`.
- `record(now)` returns named devices, the group names the host set, `attention`, the last mark, the coverage blind list, and lock readiness.
- `device(id, now)` returns one device: name, group, class suggestion, last seen, learned destinations, families, and ports, the open incident, `story` text when an incident is open, advice, and readiness. `assigned` is the class the host already set, or `null`.
- `group(name, now)` returns the devices the host put in that group, plus their open attention items. An unknown group returns empty lists. The library does not create groups.
- `sinceMark(quietMs)` returns one sentence from `changes` against the stored mark: devices first seen, incidents opened, incidents closed, and devices gone quiet. Leave `quietMs` out and the quiet count is 0. The same inputs produce the same sentence. There is no model and no network call.
- `forget(device)` drops that device's name, group, household events, and acks for its incidents.
- `exportRecord({ key, now })` signs the household record with the baseline HMAC: HMAC-SHA256 over the canonical body, `sig` removed. `verifyRecord(doc, key)` checks that signature. A field named `detectionRate`, `detection-rate`, or `detection_rate` fails the check.
- `@hubvik/cli` prints `hubvik house`, `hubvik attention`, `hubvik timeline`, and `hubvik record` from a JSONL file. Those commands feed the file on a throwaway engine and print the same facts.

### Gate

Each version's gate is the previous version's gate, then `npm run gate` green on that version's tree. No new detector row is live. D-85 is unchanged.

## 0.23 Blocking, in optional parts (2026-12-26)

`require('hubvik')` still only reports. It does not block, drop, or rewrite traffic, and this section changes no detector, threshold, or severity. `hubvik/enforce` is an optional part of the same npm package (D-185). It blocks a clear attack at once, for a limited time, and tells the owner after (D-173).

The source of the parts is in the root folders `enforce/`, `learn/`, and `owner/`. `scripts/sync-parts.mjs` copies each `src` folder into `packages/core` before a pack. The engine never loads a part, and a test checks that on the packed package. A part never starts a process. Practice mode (`dryRun: true`) stays the default.

### 0.23.1 Behavior

- `createEnforcer({ mode, dryRun })`. `mode` is `auto` (default) or `approve`. `auto` blocks with no person and needs `onNotify`. `approve` waits for a named person.
- `dryRun` is `true` by default. The decisions and messages are the same, and `run` is never called. `dryRun: false` needs a host-supplied `run(script)` and at least one MAC in `protect.macs`.
- An anomaly from a detector outside the two lists below never blocks. It stays a report.
- Block lengths are `autoSteps`. The first block starts at the detector's `firstStep`. Each return within `strikeMs` after a block ended moves one step up.
- `firstStep` follows how soon the detector can report the same target again. 0, the next window: `brute-force-out`, `horizontal-scan`, `packet-flood`, `egress-flood`. 1, once per hour: `proxy-relay`, `spam-relay`. 2, once per address: `coap-amplification`, `reflection-participation`, `tftp-activity`, `tor-or-proxy`, `threat-intel-match`.
- `threat-intel-match` waits for a person unless the host lists it in `autoDetectors`.
- A protected target is not blocked. The owner gets an urgent message.
- `undo` and `reject` keep that target quiet for the same detectors for `rejectMs`, and clear its step.
- An automatic block that would make more than `maxAutoDevices` different devices within `autoWindowMs` is not applied. Automatic blocking pauses until `resume({ by })`. Time alone does not resume it. A person can still approve.
- `onNotify` gets `blocked`, `not-blocked`, `ended`, or `paused`. The same `not-blocked` message is sent once per `notifyMs`. An error in `onNotify` is audited and does not undo a block.
- The host calls `tick()` from a timer. It reports ended blocks and retries failed and held automatic blocks.
- The package never starts a process. `pack-check` fails it when a packed code file requires `child_process` or `worker_threads`, the same rule as `respond-nftables`.
- `isolate-device`: `brute-force-out`, `horizontal-scan`, `packet-flood`, `proxy-relay`, `spam-relay`.
- `block-destination`: `coap-amplification`, `egress-flood`, `reflection-participation`, `tftp-activity`, `threat-intel-match`, `tor-or-proxy`. It applies to one device and one address.
- Each of those is a live hard-rule detector, and a test fails when one is not. No `ot-*` detector is in the list. A shadow anomaly is ignored.
- A device is matched by MAC. A device id that is not a MAC needs `macOf`. Without a MAC, or without an address for `block-destination`, there is no proposal.
- Loopback, link-local, multicast, reserved, and `protect` targets are never proposed.
- All rules live in the table `inet hubvik_enforce`. No host rule is edited. Each element has a kernel timeout, so a block ends when the process is gone.
- `undo` ends one block. `stop` removes the table, does not wait for a hung `run`, and adds no block until `start`. In `auto` mode it also drops waiting proposals.
- When `run` fails or takes longer than `runTimeoutMs`, the block is listed as `unconfirmed`. An automatic one is retried.
- `restore` checks every row again, including against `protect`. One bad row rejects the document. A checkpoint from `dryRun: true` is ignored when `dryRun` is false. The document is not signed, so the host keeps it private.

### 0.23.2 Defaults of `hubvik/enforce` (D-171, D-174)

| Option           | Default                   | Meaning                                                                        |
| ---------------- | ------------------------- | ------------------------------------------------------------------------------ |
| `autoSteps`      | 600000, 3600000, 86400000 | Automatic block lengths                                                        |
| `strikeMs`       | 86400000                  | A return within 24 hours after a block counts as a repeat                      |
| `maxAutoDevices` | 3                         | Different devices blocked automatically within `autoWindowMs` before the pause |
| `autoWindowMs`   | 600000                    | The window for `maxAutoDevices`                                                |
| `notifyMs`       | 3600000                   | The same `not-blocked` message is sent once per hour                           |
| `runTimeoutMs`   | 10000                     | A slower `run` counts as failed                                                |
| `ttlMs`          | 600000                    | A block a person approves lasts 10 minutes                                     |
| `maxTtlMs`       | 86400000                  | The longest block, and the highest value for this option                       |
| `pendingMs`      | 3600000                   | A proposal lapses after 1 hour                                                 |
| `rejectMs`       | 86400000                  | An undone or rejected target stays quiet for 24 hours                          |
| `maxPending`     | 256                       | Waiting proposals, remembered undos, steps, and sent messages                  |
| `maxActive`      | 32                        | Blocks at one time                                                             |
| `maxPerHour`     | 10                        | Approvals in one hour, and separately automatic blocks                         |
| `auditCap`       | 1000                      | Audit entries kept in memory                                                   |

### 0.23.3 Evidence

`enforce/test/enforce.test.js` and `auto.test.js` cover the behavior above. One test runs seven real detectors and checks that `firstStep` matches when each reports again. `scripts/enforce-linux-check.mjs` applies the scripts to a Linux kernel in Docker and checks the result with ping. It is manual and is not in the gate. No real gateway and no real traffic has been used.

In `eval/results/scorecard.json`, none of the 11 detectors has a false positive over 72.7037175925926 benign device-days of the IoT-23 malware split. The 95% upper bound for each is 0.0502 per device-day. Four of them fired on attack traffic: `brute-force-out`, `packet-flood`, `spam-relay`, and `tftp-activity`. `threat-intel-match` is marked `no-data`. This does not meet the 30-day pilot that D-170 asked for. The person chose automatic blocking without it (D-173).

### 0.23.4 Slowing, the fence, and the owner screen (D-175, D-176)

- `slow-device`: `fan-out`, `volume-spike`. Neither is a hard rule, so neither can block. The device may send `slowPerSecond` 20 packets a second for `slowMs` 600000. At most `maxSlow` 16 devices, counted apart from blocks. No step, no pause.
- `sameNetwork: true` writes each block to the table `bridge hubvik_enforce` too.
- `wifi(args)` gets `hostapd_cli` arguments: `deny_acl ADD_MAC`, `deauthenticate`, `deny_acl DEL_MAC`. That list has no kernel timer. The enforcer remembers what it added and removes it on `tick`, `undo`, `stop`, or the next `start`. Not tested on real Wi-Fi.
- `askFirst(detector)` removes automatic blocking for one detector. Only `allowAuto` by a person returns it.
- `createFence` keeps its rules in `inet hubvik_fence`. A place is an address, a range, a name, or `*.name`. Names open the addresses in DNS answers for `addressMs` 86400000. An answer with a private or special address opens nothing. Every rule has a `leaseMs` 3600000 timeout that `tick` renews, and allowed places outlast the limit by 120 seconds, so a crash frees the device.
- `newDevices` is `off` by default. `report` asks. `hold` cuts an unknown device off until `welcome`.
- Fence caps: `maxFenced` 64, `maxPlaces` 128, `maxAddresses` 256, `maxWaiting` 64, `maxKnown` 4096, `auditCap` 1000. `notifyMs` is 86400000 and `runTimeoutMs` is 10000.
- `hubvik/owner` listens on 127.0.0.1 by default and encrypts only with `listen({ tls })`. It needs a password of at least 12 characters, checks `Host` and `Origin`, uses a token in each form, runs no script, and locks an address for 15 minutes after 5 wrong passwords. Alerts are tried 4 times.

### 0.23.5 Learning (D-177)

- `hubvik/learn` never blocks. Trust is `(right + 1) / (right + wrong + 2)`. One device gives one vote per detector per day, and the last answer counts. An unanswered block changes nothing.
- A detector asks first when `wrong` is at least `minWrong` 2 and at least `maxWrongShare` 0.2 of its answers.
- A place is suggested after `minDays` 3 different days, once the device was watched for `learnDays` 7 days. A hard rule other than `bogon-destination` drops places first seen in the last `distrustMs` 86400000, and stops learning for the same time.
- Caps: `maxDevices` 512, `maxPlaces` 256. A full place list stops learning.
- No neural network. The malware split has 17 attack instances.

### 0.23.6 Checking, groups, repair, and disguise (D-179, D-180)

- `read(args, input)` is supplied by the host and returns what `nft` prints. With it, `tick` reads the firewall back each `verifyMs` 60000 for the enforcer, the fence, and the groups. A difference is put right and reported as `repaired`. A failed read is reported as `check-failed`.
- Each block set has a kernel counter. `stopped` is the sum over its tables. It is null without `read` and for `slow-device`.
- `checkGateway({ read, sameNetwork })` tests every script with `nft -c`, and looks for flow offload. It changes nothing.
- `createGroups` keeps its rules in `inet hubvik_groups`, and with `sameNetwork` in `bridge hubvik_groups`. `notTo` stops calls. Answers pass. A routed answer is known by connection tracking. On a bridge a TCP call is known by its first packet, and other traffic passes for 120 seconds after the other side sent something. Caps: `maxGroups` 16, `maxDevices` 256, `maxPairs` 4096, 1024 learned addresses. The other options are those of the fence. Groups are not in a checkpoint.
- `repair(id, { by, places })` applies to an `isolate-device` block. The device may reach at most 16 places and 64 addresses, on ports 80 and 443. A place is a name or a public address. It ends with the block.
- With `blocked`, the fence compares each device that is not known with the blocked ones. It is a match when the DHCP fingerprint or at least 2 names are the same and no other device has them, and the blocked device is silent. Only a device that appeared after the block started is compared, for 3600000 ms after it is first seen. Devices first seen within 600000 ms of the start of the fence are skipped. A match is held and the owner is asked. It never extends a block.

### 0.23.7 Habits, twins, and readiness (D-181)

- These only send a message through `onUnusual`. None of them can block.
- `amount`: today is at least `amountFactor` 5 times the highest of the last 14 days and at least `minBytes` 10000000, after `learnDays`. A stored day counts as at most twice the old highest.
- `hour`: active at an hour that was never seen, after 14 days, for a device active at 12 hours or fewer.
- `twin`: of at least 3 ready devices with the same `kindOf`, exactly one has names of its own, or one sends more than `amountFactor` times the next. Checked once a day.
- `readiness` is `ready` after `readyDays` 7 days with traffic in practice, with an answer for each practice block and no mistake that could happen again. Events from before practice started do not count.
- `confirm` and `deny` work for the last 1000 blocks, also after they ended.

### 0.23.8 Owner screen additions (D-182)

- Roles: `owner` may do everything. `helper` may undo, confirm, deny, reject, refuse, and send a test alert. `viewer` may only look. At most 16 people, each with a different password. The server checks the role for each action.
- `createCertificate` makes a self-signed ECDSA certificate for at most 397 days.
- `quiet: { from, to }` holds alerts that are not urgent, at most 100, until the hours end.
- `record` keeps at most 200 entries for each of 512 devices, and 35 days of counts. `tick` sends the summary of the last 7 days once a week.

### 0.23.9 Joining facts (D-183)

Fixed rules and counts. No model.

- `touched`: devices at home that an `isolate-device` target contacted in the 3600000 ms before the block, newest first, at most 64. Only an address that a seen device uses counts. The gateway, port 53, and port 123 do not. Caps: 512 devices, 64 contacts for each, 1024 addresses. The host calls `enforcer.observe(event)` before `engine.feed(event)`.
- Two or more kinds of attack from one MAC within 3600000 ms move an automatic block one step up. Slowing detectors, detectors that ask first, and refused reasons do not count.
- `watchAfter`, off by default: after an automatic `isolate-device` block ends, the device is slowed for `slowMs`. The audit event is `watched`. There is none after `undo` or `stop`.
- `askFirst` and `allowAuto` take an optional `device`. At most `maxPending` pairs.
- `onAskFirstFor(detector, device)` uses the limits of 0.23.5 on the remembered blocks of one device. When the host gives it, a detector asks first for all devices only after mistakes on at least 2 devices.
- `growth`: the median of the last 7 days is at least `growthFactor` 3 times the median of the 7 days before, and at least `minBytes`. At most once in 7 days.
- `several`: 3 kinds of signs within 24 hours. `learn/src/clues.js` lists 7 kinds and their soft detectors. A sign within 600000 ms of the one before is not counted. A device known for less than `learnDays` has none. At most once in 24 hours. Not in a checkpoint.
- `next()`: at most 3 steps in a fixed order: a failed firewall check, a pause, failed alerts, blocks, disguises, waiting proposals, new devices, small signs, unanswered blocks. One step for each device.
- `joinMs`, 0 by default and at most 3600000: calm notices after another one about the same device wait and are sent as one. At most 64 devices and 50 notices for each. On the screen, notices about one device at most 1800000 ms apart are one story.

# PART A — ENGINE

## A1. Purpose

A library that runs on a network gateway, learns what each device behind it normally does on the network, and emits an event when a device's behavior changes or matches a known-bad pattern.

**It is a detector, not a firewall.** It never blocks, drops or modifies traffic. The host product decides the action.

**Target hosts:** IoT gateways, smart-home hubs, building-management servers, small network appliances, OpenWrt-class routers running Node.

**Core non-goals:** packet capture, payload/DPI signatures, blocking, cloud telemetry, deep-learning models in core. Rationale in Part D.

## A2. Input model — tiered

The 0.0.1 event `{ device, dst, bytes, ts }` can only drive 4 detectors. Most network-level detection needs more fields. Inputs are therefore defined in **tiers**. The host sends whatever it has; **each detector declares the tiers it needs and is disabled automatically if they are missing.** `engine.stats().detectors` reports which are active and why others are off.

| Tier   | Name                    | Typical source on a gateway                                                                                         | Adds                                                                                         |
| ------ | ----------------------- | ------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| **T0** | Summary                 | DNS log, simple conntrack                                                                                           | `device, dst, bytes, ts`                                                                     |
| **T1** | Flow                    | conntrack, NetFlow/IPFIX, nftables counters                                                                         | 5-tuple, direction, protocol, ports, bytes up/down, packets, duration, TCP outcome           |
| **T2** | DNS                     | dnsmasq / Unbound / CoreDNS logs                                                                                    | query name, qtype, rcode, answers, TTLs, resolver used                                       |
| **T3** | TLS/HTTP metadata       | Zeek, Suricata EVE, nDPI, eBPF                                                                                      | SNI, ALPN, JA4, cert subject/issuer/validity/fingerprint, HTTP host/UA                       |
| **T4** | Link layer              | ARP table, DHCP server log, mDNS/SSDP listener, IPv6 RA                                                             | MAC↔IP bindings, DHCP fingerprint (option 55 list, vendor class, hostname), RA sources       |
| **T5** | Application/OT protocol | Zeek built-in analyzers (Modbus, DNP3, MQTT), CISA's ICSNPP Zeek plugins (BACnet, S7comm, EtherNet/IP), broker logs | Protocol operation: BACnet service, Modbus function code, MQTT topic/QoS, RTSP/ONVIF actions |

```ts
// T5 — type: 'app'
{ type: 'app', device, ts, proto: 'bacnet'|'modbus'|'dnp3'|'knx'|'s7'|'enip'|'mqtt'|'coap'|'rtsp'|'onvif'|'stratum'|'smtp',
  role: 'client'|'server', peerIp, op: string,  // e.g. 'WriteProperty', 'fc16', 'SUBSCRIBE'
  target?: string,                              // object/register/topic/URI
  value?: string|number, result?: 'ok'|'error'|'reject' }
```

### A2.1 Event shapes

```ts
// T0 (unchanged, still valid)
{ device: string; dst?: string; bytes?: number; ts?: number }

// T1 flow — type: 'flow'
{ type: 'flow', device, ts,
  srcIp, srcPort, dstIp, dstPort,
  proto: 'tcp'|'udp'|'icmp'|'gre'|number,
  direction: 'out'|'in'|'lan',          // lan = device ↔ another local device
  bytesOut, bytesIn, pktsOut, pktsIn, durationMs,
  tcpOutcome?: 'established'|'rejected'|'no-response'|'reset',
  dstName?: string }                     // hostname if host already resolved it

// T2 DNS — type: 'dns'
{ type: 'dns', device, ts, qname, qtype, rcode,
  answers?: { type, value, ttl }[], resolver: string }

// T3 TLS — type: 'tls'
{ type: 'tls', device, ts, dstIp, dstPort, sni?, alpn?: string[], ja4?,
  cert?: { subject, issuer, notBefore, notAfter, sha256, selfSigned } }

// T3 HTTP — type: 'http'  (cleartext only)
{ type: 'http', device, ts, dstIp, dstPort, host?, method, path?, userAgent?, status?,
  direction?: 'out' | 'in' }          // out = the device sent the request; in = the device received it

// T4 link layer — type: 'arp' | 'dhcp' | 'ra' | 'discovery'
{ type: 'arp',  ts, ip, mac, op: 'request'|'reply'|'gratuitous', iface? }
{ type: 'dhcp', ts, mac, msg: 'discover'|'request'|'ack'|'offer'|..., serverIp?,
  hostname?, vendorClass?, paramList?: number[], requestedIp? }
{ type: 'ra',   ts, srcMac, srcIp, prefixes: string[], routerLifetime }
{ type: 'discovery', device, ts, proto: 'mdns'|'ssdp'|'ws-discovery'|'coap', srcIp, direction }
```

- `dst`/`qname`/`sni` are lowercased, trailing dot removed, IDN converted to punycode.
- IPv4 and IPv6 are both first-class. IPv4-mapped IPv6 is normalized to IPv4.
- Validation: unknown `type` → `TypeError`. Malformed optional fields are dropped with a counted `warning`, not thrown, because gateway logs are messy.

### A2.1a Fields added since 2.1 (already in code unless marked)

| Event       | Field                                                                                          | Notes                                                                                                                                                                                                                           |
| ----------- | ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `flow`      | `icmpType?: number`                                                                            | Shipped. Used by `icmp-redirect` and `icmp-tunnel`                                                                                                                                                                              |
| `flow`      | `ttl?: number`                                                                                 | **New in 0.5.** Optional. Integer 0–255, otherwise dropped with `FIELD_DROPPED`. Read by `ttl-anomaly`. No shipped adapter fills it today; `ttl-anomaly` is inactive until a host supplies it                                   |
| `http`      | `direction?: 'out' \| 'in'`                                                                    | **New in 0.8.** `out` = the device sent the request. `adapter-zeek` sets it from the local side of `id.orig_h` / `id.resp_h`; `adapter-suricata-eve` from `src_ip` / `dest_ip`. Any other value is dropped with `FIELD_DROPPED` |
| `tls`       | `version?: string` (≤ 32 chars)                                                                | Shipped                                                                                                                                                                                                                         |
| `mapping`   | `{ type:'mapping', device, ts, proto:'upnp'\|'nat-pmp'\|'pcp', port, externalPort?, ttlSec? }` | Shipped (T1). Was missing from 2.1                                                                                                                                                                                              |
| `dhcp`      | `fingerprint?: string` (≤ 255 chars)                                                           | **New in 0.5.** Opaque host-supplied DHCP fingerprint, e.g. the option-55 list joined with commas plus vendor class. Core never derives it                                                                                      |
| `discovery` | as in A2.1                                                                                     | **New in 0.5.** Accept and validate it. No detector consumes it until `discovery-spoof` (1.x). Until then it only updates `stats()`                                                                                             |

### A2.1b Fields added in 3.3 (all optional, D-45)

None of these fields is required by a live detector. Each is read only by a Part G section or a B22 row. No shipped adapter fills them until that adapter is verified on real logs. A malformed value is dropped with `FIELD_DROPPED`, never thrown.

| Event  | Field                                     | Validation                                                                                | Read by                                                        |
| ------ | ----------------------------------------- | ----------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| `dhcp` | `options?: number[]`                      | ≤ 64 entries, each an integer 0–255, deduplicated                                         | `dhcp-route-injection`, `wpad-hijack`                          |
| `dhcp` | `routes?: string[]`                       | ≤ 16 entries, each a valid IPv4 or IPv6 CIDR                                              | `dhcp-route-injection` (option 121 / 249, decoded by the host) |
| `dhcp` | `wpadUrl?: string`                        | ≤ 255 chars                                                                               | `wpad-hijack` (option 252)                                     |
| `flow` | `splt?: { len: number[]; iat: number[] }` | Each ≤ 10 entries. `len` −65535…65535, sign is direction (+ out, − in). `iat` 0…600000 ms | G11, `flow-shape-change`                                       |
| `app`  | `flags?: string[]`                        | ≤ 8 entries, each ≤ 16 chars                                                              | `mqtt-retained-command`                                        |
| `app`  | `unitId?: number`                         | Integer 0–255                                                                             | `modbus-unit-sweep`                                            |
| `ra`   | `count?: number`                          | Integer 1–1,000,000. Default 1. RAs the host aggregated into one event                    | `ra-flood`                                                     |
| `wifi` | `op` value `probe-resp`                   | Added to the F19 `op` enum. `ssid` required with it                                       | `karma-responder`                                              |

`app` events with proto `rtsp` and op `DESCRIBE`, `SETUP` or `PLAY` are already valid (A2). `rtsp-new-viewer` reads them.

### A2.3 Event time, ordering and the watermark (new in 0.5)

The engine runs on **event time** (`ev.ts`), never on wall-clock time, except where a host passes `now` explicitly.

- **Watermark.** The engine keeps `watermark = max(ev.ts)` over all accepted events from all devices. `stats().watermark` exposes it.
- **Reorder buffer.** Option `reorderMs` (default `0`). `reorderMs: 0` creates no buffer and delivers each event immediately, which is the behavior `test/diff/` locks. When `reorderMs > 0`, `feed()` puts each accepted event into one buffer ordered by `(ts, arrival seq)`. Ties keep arrival order. An event is released to the detectors when `ts <= watermark - reorderMs`. `flush()` and `tick(now)` release every buffered event with `ts` at or under the new limit before they do their own work. A bare `flush()` releases the whole buffer. Option `maxBuffered` (default 50,000). On overflow the oldest event is released immediately and the engine emits `warning` `REORDER_OVERFLOW` once per minute of event time. `checkpoint()` and `restore()` include the buffer. Hosts that merge two or more log sources must set `reorderMs: 5000`. Alerts are delayed by that much.
- A backward step that stays inside the device's current open window is always accepted, whatever `reorderMs` is. A backward step outside that window and larger than `reorderMs` is a `CLOCK_JUMP`.
- An event older than the release limit (`watermark - reorderMs`), or older than the start of the device's oldest open window minus `reorderMs`, is `warning` `LATE_EVENT` and is dropped. It never re-opens a closed window. After a drain, an event that falls in a closed window is also `LATE_EVENT`.
- **`flush()` with no argument** is an end-of-input drain. It closes every open window whose start is ≤ the watermark, including the window that contains the watermark, then calls `tick(watermark)`. `flush(now)` closes only windows whose end is ≤ `now`. A live host calls `flush(now)` or `tick(now)` from a timer, not a bare `flush()`.

### A2.2 Adapters (separate packages, not core)

Core stays zero-dependency. Parsers ship as optional packages that turn log lines into events:

`@hubvik/adapter-conntrack`, `-dnsmasq`, `-unbound`, `-zeek`, `-suricata-eve`, `-ipfix`, `-openwrt`, `-nftables`, `-ssdp`.

## A3. Concepts

| Term                    | Meaning                                                                                                                                         |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| **Device**              | Opaque stable ID chosen by host (MAC recommended).                                                                                              |
| **Window**              | Fixed epoch-aligned bucket, `windowMs` (default 60 s).                                                                                          |
| **Baseline**            | Per-device, per-detector learned state.                                                                                                         |
| **Learning / Watching** | Per device. Learning starts at first event and lasts `learnMs`.                                                                                 |
| **Hard rules**          | Detectors that fire **even during learning** (§B10). Prevents a compromised device from teaching itself "normal".                               |
| **Peer group**          | Devices the host marks as the same model/role. Enables cross-device comparison (§B9).                                                           |
| **Incident**            | A correlated group of anomalies on one device (§C1).                                                                                            |
| **Alert** (3.3)         | The paging decision: an incident, hard-rule anomaly or campaign that crossed the G2 threshold. Hosts page on alerts and log anomalies.          |
| **Annotation** (3.3)    | A host-declared context window (maintenance, firmware update, user action) that changes how anomalies are scored, never whether they fire (G3). |

Lifecycle:

```
first event ─► LEARNING ─(learnMs | lock())─► WATCHING ─(relearn())─► LEARNING
                     importBaseline() ──────────┘
Hard-rule detectors run in both states.
```

## A4. Public API

```js
const { createEngine, Engine, detectors, SEVERITY } = require('hubvik');
```

| Rule                                                            | Behavior                                                                                                                                                                                  |
| --------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `createEngine(opts)`                                            | Factory.                                                                                                                                                                                  |
| `feed(event)`                                                   | Synchronous. Validates, routes to detectors by tier, emits synchronously.                                                                                                                 |
| `feedBatch(events)`                                             | Same, sorted by `ts` first.                                                                                                                                                               |
| `flush(now?)`                                                   | No argument drains open windows whose start ≤ the watermark, then `tick(watermark)`. `flush(now)` closes windows whose end ≤ `now` and does not close a window that still contains `now`. |
| `lock(device?)`                                                 | End learning for one or all devices.                                                                                                                                                      |
| `relearn(device, { detectors? })`                               | Reset baseline (all or listed detectors) and re-enter learning.                                                                                                                           |
| `allow(device, kind, value)`                                    | Add to frozen baseline: `kind` ∈ `dst`, `port`, `asn`, `country`, `ja4`, `certIssuer`, `resolver`, `peer`, `fingerprint`. `fingerprint` is an allowed DHCP fingerprint for that device.   |
| `suppress(device, detector, { untilTs, match? })`               | Mute a detector for a device, optionally only for matching `actual`.                                                                                                                      |
| `ack(anomalyId)`                                                | Mark handled; used by incident scoring decay.                                                                                                                                             |
| `forget(device)`                                                | Delete all state.                                                                                                                                                                         |
| `setPeerGroup(device, groupId)`                                 | Assign peer group.                                                                                                                                                                        |
| `exportBaseline({ devices? })` / `importBaseline(b, { merge })` | §A6. Import validates fully before mutating.                                                                                                                                              |
| `use(detector)`                                                 | Register a custom detector (§A5).                                                                                                                                                         |
| `stats()`                                                       | Counters, active/disabled detectors with reasons, memory estimate.                                                                                                                        |
| `digest(sinceTs)`                                               | Plain-language summary of live anomalies at or after `sinceTs`. Ring capped by `explainCap`. Not checkpointed.                                                                            |
| `inventory()`                                                   | Seen devices, learned ports, identity addresses, and class suggestions only when `classSuggest` is on. Does not assign a class.                                                           |
| `exportDecisions()`                                             | JSON of flagged destinations. The host may upload it. The function opens no socket.                                                                                                       |
| `counts(sinceTs)`                                               | Fire counts on the report ring. Does not change a detector.                                                                                                                               |
| `hints(sinceTs)`                                                | Hint text already stored. Empty unless `responseHints` is on. Does not apply a hint.                                                                                                      |
| `noisy()`                                                       | Detectors already over the labeled noisy bar. Does not change a threshold.                                                                                                                |
| `quiet(now, quietMs)`                                           | Seen devices quiet for `quietMs`. Does not emit `went-silent`.                                                                                                                            |
| `attacks(sinceTs)`                                              | Stages, technique ids, and up to 8 destinations already on live anomalies. `progressing` when two stages are present. Does not run a detector.                                            |
| `shadow(sinceTs)`                                               | Shadow anomalies already emitted. Same shape as `attacks`. Does not promote a detector.                                                                                                   |
| `campaigns(now)`                                                | Campaigns already open. Does not emit `campaign`.                                                                                                                                         |
| `waves(sinceTs)`                                                | A detector that already fired on three or more devices. Does not change a threshold.                                                                                                      |
| `openIncidents(now)`                                            | Incidents already open. Does not emit `incident`.                                                                                                                                         |
| `overview(now, sinceTs?)`                                       | Attacks, waves, incidents, campaigns, shadow hits, and counts in one read. `sinceTs` left out is 0. Does not emit.                                                                        |

Events:

| Event        | Payload                               |
| ------------ | ------------------------------------- |
| `anomaly`    | `Anomaly` (§A7)                       |
| `incident`   | `Incident` (§C1), opened or escalated |
| `learned`    | `{ device, ts }`                      |
| `device-new` | `{ device, ts, firstEvent }`          |
| `warning`    | `{ code, message, device? }`          |

A throwing listener is caught and re-emitted as `warning` `LISTENER_ERROR`; engine state stays consistent.

### A4.1 API added in 0.5

| Method / option                   | Behavior                                                                                                                                                                                                                                                                                                                                                                                  |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tick(now?)`                      | Runs time-based checks (`went-silent`, `tier-silent`, `input-gap`) at `now`, defaulting to the watermark. `flush()` calls it. Hosts with no traffic for a while call it from a timer with an explicit `now`.                                                                                                                                                                              |
| `checkpoint()` → object           | JSON-safe runtime snapshot: everything `exportBaseline()` has **plus** the engine-wide LAN tables on `ctx.scratch` (ARP bindings, DHCP leases, learned DHCP servers and routers), the watermark, per-device learning progress, and the reorder buffer when one exists. Capped at 16 MB serialized; over cap → `warning` `CHECKPOINT_TRUNCATED` and the oldest LAN rows are dropped first. |
| `restore(cp, { verify? })`        | Validates fully, then replaces state. Same rejection rules as `importBaseline` plus HMAC verify when given. Unknown scratch table, or a known table with the wrong shape → reject.                                                                                                                                                                                                        |
| `stats().learningQuality[device]` | `{ windowsActive, families, suspicious: string[], ready: boolean }`. `ready` is false while any `SUSPICIOUS_LEARNING` reason is open or `windowsActive < minLearnWindows`.                                                                                                                                                                                                                |
| option `minLearnWindows`          | Default `0` (today's behavior). When > 0, a device stays learning after `learnMs` until it has this many windows with at least one event. 500 suits devices with a steady heartbeat; leave at 0 for devices that can be idle for days, such as printers. A device held in learning emits `warning` `LEARNING_EXTENDED` once.                                                              |
| option `reorderMs`                | See A2.3. Default `0`.                                                                                                                                                                                                                                                                                                                                                                    |
| option `maxBuffered`              | Default 50,000. Cap on the reorder buffer. See A2.3.                                                                                                                                                                                                                                                                                                                                      |
| option `promote`                  | Default `false`. See A6.1.                                                                                                                                                                                                                                                                                                                                                                |
| option `identity`                 | `'off'` or `'auto'`. Default `'off'`. See F8. `'auto'` re-keys an IP device id to the MAC in the identity table.                                                                                                                                                                                                                                                                          |
| `loadIndicators` type `proxy-sdk` | New indicator type. Domain match like `domain`. Used only by `proxy-sdk-traffic` (B20).                                                                                                                                                                                                                                                                                                   |

### A4.2 API added in 3.3 (all opt-in, D-46)

Every option below defaults to today's behavior. With all of them at their defaults, `test/diff/` is byte-identical and the `anomaly` stream is unchanged.

| Method / option                                                       | Section | Default      | Behavior                                                                             |
| --------------------------------------------------------------------- | ------- | ------------ | ------------------------------------------------------------------------------------ |
| option `scoring`                                                      | G1      | `'additive'` | `'lr'` turns on likelihood-ratio evidence fusion for incidents                       |
| option `alerts`                                                       | G2      | `false`      | `true` emits the `alert` event                                                       |
| `annotate(target, spec)` / `removeAnnotation(id)` / `annotations(q?)` | G3      | none         | Context windows that change scoring, never detection                                 |
| option `drift`                                                        | G4      | `false`      | Per-device baseline drift monitor. Emits `warning` `BASELINE_DRIFT`                  |
| option `audit`                                                        | G9      | `false`      | Hash-chained log of operator actions. `auditLog()`, `verifyAudit()`                  |
| option `peerSuggest`                                                  | G10     | `false`      | MinHash similarity. `stats().peerSuggestions`. Never auto-applied                    |
| `loadTemplates(list)`                                                 | G12     | none loaded  | Attack-chain templates over the anomaly stream                                       |
| `setDeviceCriticality(device, level)`                                 | G13     | `'normal'`   | `'low' \| 'normal' \| 'high' \| 'safety'`. Changes alert thresholds, never detection |
| option `outlier`                                                      | G5      | `false`      | Half-space-tree model per device class or peer group (group C)                       |
| option `sequence`                                                     | G6      | `false`      | Behavior-token Markov model per device (group C)                                     |
| option `flowShape`                                                    | G11     | `false`      | First-packet shape histograms per destination family (group C)                       |

New events: `alert` (G2), `template-match` (G12). New warning codes: `BASELINE_DRIFT`, `RELEARN_SUGGESTED`, `ANNOTATION_ABUSE`, `AUDIT_BROKEN`, `PEER_GROUP_SUGGESTED`, `TEMPLATE_INVALID`. Each code is added to `docs/ERRORS.md` in the commit that introduces it (WP-35 rule 2b).

## A5. Detector plugin interface

Every built-in detector uses the same interface, so third parties can add their own.

```ts
interface Detector {
  id: string; // 'beaconing'
  version: number; // bump when state format changes
  requires: Tier[]; // ['T1']
  defaults: Record<string, unknown>; // tunables
  hardRule?: boolean; // runs during learning
  learn?(dev, ev, ctx): void;
  check?(dev, ev, ctx): AnomalyDraft | AnomalyDraft[] | void;
  onWindowClose?(dev, window, ctx): AnomalyDraft[] | void;
  exportState?(dev): unknown; // JSON-safe, size-bounded
  importState?(dev, state): void;
  memoryEstimate?(dev): number; // bytes
}
```

Per-detector options: `createEngine({ detectors: { beaconing: { enabled: true, severity: 'high', minConnections: 20 } } })`.

## A6. Baseline format (version 3)

Version 2 and version 1 baselines still import; a version 2 file is upgraded by computing streaming stats from its stored samples (D-16).

```json
{
  "version": 3,
  "createdAt": 0,
  "engine": { "windowMs": 60000, "pkg": "hubvik@0.4.0" },
  "devices": {
    "<id>": {
      "peerGroup": "cam-model-x",
      "detectors": { "<detectorId>": { "v": 1, "state": {} } }
    }
  }
}
```

- Version 1 baselines (0.1) are read and upgraded.
- Import rejects mismatched `windowMs`, unknown detector state versions (per detector, not whole file), keys `__proto__`/`constructor`/`prototype`, arrays over cap, strings over 255 chars.
- **Optional signing**: `exportBaseline({ sign: key })` adds an HMAC-SHA256 (`node:crypto`, still zero-dep). `importBaseline(b, { verify: key })` rejects tampered files. A baseline shipped to a fleet is an attack surface: whoever edits it decides what is "normal".
- **3.3.** Group C model state (G5, G6, G11) is stored under reserved detector keys `model:outlier`, `model:sequence` and `model:flow-shape`, so the baseline version stays 3. An engine with the option off ignores those keys on import and omits them on export, the same way shadow state is handled (F1).

### A6.1 Baseline promotion (opt-in, new in 0.5)

A frozen baseline goes stale: vendors add CDN families, firmware adds ports. Without help, every change pages once and the operator clicks `allow()`. Promotion automates the safe part, and only when the host turns it on.

- `createEngine({ promote: { afterDays: 3, minHits: 10 } })`. Default `promote: false`.
- A value (destination family, port, JA4, resolver) seen while watching becomes a **candidate**. It is promoted into the baseline when it was seen on ≥ `afterDays` distinct UTC days and ≥ `minHits` times, **and** none of these happened on that device in the same period: an anomaly at `high` or above, any hard-rule anomaly, any `threat-intel-match`, `proxy-sdk-traffic` or `tor-or-proxy` hit for that value.
- Promotion emits `warning` `BASELINE_PROMOTED` with `{ device, detector, value }`. It never promotes for hard-rule detectors, OT write keys (`ot-write-new`, `ot-value-out-of-range`), `cert-change`, or anything in a device-class expectation.
- Candidates are capped at 500 per device per detector, LRU.
- Rationale: an attacker who stays quiet for 3 days and avoids every high-severity detector can get a destination promoted. That is why it is opt-in and why OT writes and certs are excluded.
- **3.3.** With `audit` on (G9), every promotion is also an audit record of kind `promote` with operator `engine`, so a review can see what the engine taught itself.

## A7. Anomaly shape

```ts
{
  id: string;                  // unique, monotonic per engine
  device: string;
  detector: string;
  category: 'destination'|'scan'|'volume'|'timing'|'dns'|'tls'|'link'|'policy'|'fleet'|'integrity'
          | 'proxy'|'ot'|'app'|'abuse'|'tunnel'|'update'|'spoof'|'posture';
  severity: 'info'|'low'|'medium'|'high'|'critical';
  confidence: number;          // 0..1, how sure the detector is
  ts: number;
  actual: string;              // display only
  expected: string;            // display only
  data: object;                // machine-readable; schema per detector
  attack?: string[];           // MITRE ATT&CK technique IDs, e.g. ['T1046']
  hardRule: boolean;           // fired during learning?
  incidentId?: string;
}
```

### A7.1 Fields added in 0.5

```ts
{
  // ...all A7 fields
  schema: 1;                    // anomaly schema version; bump on breaking shape change
  fingerprint: string;          // stable hash of detector + device + dedup key; same fact → same value across restarts
  dedupGroup?: string;          // detectors that describe the same fact share a group (see C1)
  evidence?: {                  // bounded, for the operator and the eval harness
    events: number;             // how many events contributed
    sample: object[];           // ≤ 5 normalized events, each ≤ 1 KB serialized
    window?: { start: number; end: number };
    baseline?: string;          // one-line description of the learned value it was compared with
  };
}
```

- `fingerprint` uses `node:crypto` SHA-256, hex, first 16 chars, over detector, device, and a stable dedup key. The key is the fact, not the display string `actual`. A horizontal scan's key is the destination port, so a later window with a different host count keeps the same fingerprint. No new dependency.
- `evidence.sample` never includes fields the host did not send. It is dropped entirely when the host sets `createEngine({ evidence: false })`, for hosts that forward anomalies off-box and do not want event content leaving the gateway.
- Shared `dedupGroup` values shipped in 0.5: `private-answer` (`dns-rebinding`, `private-answer-for-public-name`), `reflection` (`reflection-participation`, `coap-amplification`), `proxy-relay` (`proxy-relay`, `credential-stuffing-out` when both fire within one window).

### A7.2 Fields added in 3.3 (optional; `schema` stays 1)

```ts
{
  // ...all A7 and A7.1 fields
  context?: { annotationId: string; kind: string }[];   // G3: annotations active at ts
  llr?: number;                                         // G1: this anomaly's log-likelihood ratio, when scoring is 'lr'
  criticality?: 'low' | 'normal' | 'high' | 'safety';   // G13: the device's level at ts
}
```

Each field is present only when its option is on, so the schema version does not change. `test/types/` gains one assertion per field.

---

# PART B — DETECTOR CATALOG

Columns: **Needs** = input tier. **Rel** = release (0.1, 0.2, 0.3, 0.4, 1.0, 1.x). **FP risk** = false-positive risk on real IoT traffic, which decides default severity.

## B1. Destination and identity

| Detector                  | Behavior                                                                          | Input   | Rule                                                                                                                                           | Severity     | Risk                                                                    | Release |
| ------------------------- | --------------------------------------------------------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------ | ----------------------------------------------------------------------- | ------- |
| `new-destination`         | Host never contacted during learning                                              | T0      | Set membership; capped per window                                                                                                              | medium       | Medium: CDNs rotate hostnames                                           | 0.1     |
| `new-domain-family`       | New **registered domain** (eTLD+1), not just new hostname                         | T0/T2   | Bundled curated multi-label public-suffix subset (not the full PSL, because of the 500 KB pack cap); single-label TLDs use the last two labels | medium       | Low: removes CDN-subdomain noise                                        | 0.2     |
| `new-port`                | Device uses a destination port it never used                                      | T1      | Per-device port set, direction-aware                                                                                                           | medium       | Low for IoT                                                             | 0.2     |
| `new-protocol`            | New IP protocol (GRE, raw ICMP bursts, IPv6-in-IPv4)                              | T1      | Protocol set                                                                                                                                   | high         | Very low; GRE from a camera is Mirai GREIP/GREETH territory             | 0.2     |
| `direct-ip`               | Connection to an IP the device never resolved via DNS                             | T1+T2   | Join flow dstIp with device's recent DNS answers (TTL-bounded)                                                                                 | medium       | Low on IoT; hard-coded C2 IPs are classic                               | 0.3     |
| `new-asn` / `new-country` | Traffic to a network or country never used                                        | T1      | Offline IP→ASN/country DB loaded by host (core ships none)                                                                                     | medium / low | Medium                                                                  | 0.3     |
| `inbound-from-wan`        | Unsolicited inbound connections reaching the device                               | T1      | `direction: 'in'` from public IP without prior outbound                                                                                        | high         | Low; means port forward/UPnP exposure                                   | 0.2     |
| `upnp-port-open`          | Device opens a WAN port mapping via UPnP-IGD / NAT-PMP / PCP                      | T1/host | Host reports mapping event; flag any new mapping                                                                                               | high         | Low                                                                     | 0.3     |
| `threat-intel-match`      | Destination on a known-bad list                                                   | T0+     | Host-supplied indicator sets (IP, CIDR, domain, JA4); loaded via `engine.loadIndicators()`                                                     | critical     | Depends on feed quality                                                 | 0.2     |
| `bogon-destination`       | Traffic to reserved/unallocated/martian space on WAN side                         | T1      | Static RFC table + host-provided bogon list                                                                                                    | info         | Low                                                                     | 0.2     |
| `tor-or-proxy`            | Connections to Tor relays / known anonymizers                                     | T1      | Indicator set (Tor Project publishes relay lists)                                                                                              | high         | Very low for IoT                                                        | 0.3     |
| `p2p-pattern`             | Device acting as a P2P node (many residential peers, high ports, both directions) | T1      | Ratio of unique peers on ephemeral ports + inbound share                                                                                       | high         | Medium (some cameras use P2P relay legitimately; baseline catches that) | 0.4     |

**Note on threat intel.** The core ships **no feed**. Feed licensing changes: abuse.ch, for example, made authentication mandatory for its APIs from 30 June 2025. The host product chooses feeds, handles keys and terms, and passes indicators in. Each indicator carries `{ value, type, source, confidence, expiresTs }`. Expired indicators are ignored.

## B2. Scanning and propagation

| Detector                  | Behavior                                                    | Input   | Rule                                                                                                                                               | Severity                                                              | Risk                                                           | Release |
| ------------------------- | ----------------------------------------------------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- | -------------------------------------------------------------- | ------- |
| `fan-out`                 | Many unique hosts per window                                | T0      | Exists. Threshold `max(minFanout, k × learned max)`                                                                                                | high                                                                  | Low                                                            | 0.1     |
| `horizontal-scan`         | Same port, many hosts (worm propagation)                    | T1      | Unique dstIps per (dstPort, window); extra weight for 23, 2323, 22, 5555 (ADB), 7547 (TR-069), 37215, 52869, 80, 8080                              | critical                                                              | Very low                                                       | 0.2     |
| `vertical-scan`           | Many ports on one host (recon)                              | T1      | Unique dstPorts per (dstIp, window)                                                                                                                | high                                                                  | Low                                                            | 0.2     |
| `failed-connection-ratio` | High share of SYNs with no answer or RST                    | T1      | `tcpOutcome` ratio vs baseline, min 20 attempts                                                                                                    | high                                                                  | Low; the most robust scan signal                               | 0.2     |
| `lan-lateral`             | Device starts talking to LAN peers it never contacted       | T1      | `direction: 'lan'` peer set                                                                                                                        | high                                                                  | Low on IoT (devices rarely talk east-west except hub ↔ device) | 0.2     |
| `lan-sweep`               | ARP or ICMP sweep of the local subnet                       | T1/T4   | Unique local targets per window in ARP requests or ICMP echo                                                                                       | high                                                                  | Low                                                            | 0.3     |
| `brute-force-out`         | Device hammering auth ports on other hosts                  | T1      | Many short connections to 22/23/3389/554/1883/8080 with similar small sizes                                                                        | critical                                                              | Very low                                                       | 0.3     |
| `brute-force-in`          | Something hammering the device                              | T1      | Same, reversed; reports source                                                                                                                     | high                                                                  | Low                                                            | 0.3     |
| `exploit-probe-http`      | Known IoT exploit paths in cleartext HTTP from or to device | T3 http | Substring match of `src/data/http-probes.json` after one safe percent-decode. Severity depends on direction (see Defaults shipped in 0.8). Shadow. | critical outbound, low inbound, high inbound with 2xx, medium unknown | Low outbound. High inbound: internet scanners                  | 0.8     |

## B3. Volume and flooding

| Detector                   | Behavior                                                                                                | Input | Rule                                                                                 | Severity | Risk                     | Release |
| -------------------------- | ------------------------------------------------------------------------------------------------------- | ----- | ------------------------------------------------------------------------------------ | -------- | ------------------------ | ------- |
| `volume-spike`             | Far more bytes in a window                                                                              | T0    | Exists. Fix: count idle windows                                                      | high     | Medium for cameras       | 0.1     |
| `volume-spike-hourly`      | Spike vs the **same hour of day** baseline                                                              | T0    | Per-hour-of-day mean/std                                                             | high     | Lower than flat baseline | 0.2     |
| `upload-ratio-shift`       | Up/down ratio flips (thermostat suddenly uploading)                                                     | T1    | EWMA of bytesOut/(bytesIn+bytesOut) vs learned band                                  | high     | Low                      | 0.2     |
| `slow-exfil`               | Small but sustained upload increase over hours                                                          | T1    | CUSUM on hourly bytesOut vs learned mean                                             | high     | Medium                   | 0.3     |
| `packet-flood`             | High packet rate with tiny packets (SYN/UDP/ICMP flood)                                                 | T1    | pps vs baseline and avg bytes/pkt < 100                                              | critical | Very low                 | 0.2     |
| `protocol-mix-shift`       | UDP/ICMP/GRE share jumps                                                                                | T1    | Per-window proportion vs learned band (chi-square or simple band)                    | high     | Low                      | 0.3     |
| `reflection-participation` | Device answering SSDP/mDNS/CoAP/WS-Discovery/NTP to WAN addresses: it is being used as a DDoS reflector | T1/T4 | Outbound UDP from those service ports to public IPs, response/request byte ratio > 3 | critical | Very low                 | 0.2     |
| `connection-churn`         | Huge number of short connections (HTTP flood, Slowloris inverse)                                        | T1    | New connections/window vs baseline                                                   | high     | Low                      | 0.3     |

## B4. Timing and rhythm

| Detector            | Behavior                                                                  | Input | Rule                                                                                                                                                                                             | Severity | Risk                                                                                                                   | Release |
| ------------------- | ------------------------------------------------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------- | ---------------------------------------------------------------------------------------------------------------------- | ------- |
| `wrong-time`        | Active in an hour never seen                                              | T0    | Exists. Fix day/hour clock mismatch                                                                                                                                                              | low      | Medium                                                                                                                 | 0.1     |
| `new-beacon`        | **New** periodic communication to a non-baseline destination              | T1    | Per (device, dst) inter-arrival times: low dispersion (MAD/median), low skew, ≥ 20 connections, consistent sizes. Score 0–1                                                                      | high     | **High if applied to everything**: IoT devices beacon to vendors all day. Only score destinations outside the baseline | 0.3     |
| `beacon-change`     | A known vendor beacon changes period or size sharply                      | T1    | Compare learned period/size to current                                                                                                                                                           | medium   | Medium (firmware updates)                                                                                              | 0.4     |
| `long-connection`   | New long-lived session (reverse shell, tunnel)                            | T1    | durationMs above learned p99 to a non-baseline dst                                                                                                                                               | high     | Low                                                                                                                    | 0.3     |
| `went-silent`       | Device stops all traffic (bricked, unplugged, wiped, blocked by attacker) | T0    | No events for `k ×` learned max gap during its active hours                                                                                                                                      | medium   | Medium                                                                                                                 | 0.2     |
| `day-of-week-drift` | Weekend/weekday pattern change                                            | T0    | Per-weekday activity profile. Shadow. Quiet until 14 days. Fires when the day's windows are at least max(8, 3 × the learned weekday mean), or the learned mean is at least 8 and the day is idle | low      | Medium; needs ≥ 2 weeks learning                                                                                       | 0.9     |

## B5. DNS

| Detector          | Behavior                                                                                                        | Input        | Rule                                                                                                                                                             | Severity | Risk                                                                          | Release |
| ----------------- | --------------------------------------------------------------------------------------------------------------- | ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ----------------------------------------------------------------------------- | ------- |
| `dga`             | Algorithmically generated domains                                                                               | T2           | Per-label entropy + bigram score against bundled English/brand n-gram table + vowel/digit ratio; fire on a burst, not a single name                              | high     | Medium per name, low per burst                                                | 0.3     |
| `nxdomain-burst`  | Many NXDOMAIN answers (DGA trying names, misconfig)                                                             | T2           | NXDOMAIN rate vs baseline, min count                                                                                                                             | high     | Low                                                                           | 0.2     |
| `dns-tunnel`      | Data hidden in DNS queries                                                                                      | T2           | Long labels (> 40 chars), high entropy, many unique subdomains under one parent, TXT/NULL/CNAME share, query volume vs baseline                                  | critical | Low with the combined score                                                   | 0.3     |
| `resolver-bypass` | Device stops using the gateway resolver: direct UDP/TCP 53 to outside, DoT (853), or DoH to known DoH endpoints | T1/T2        | Resolver set in baseline; DoH endpoint list as indicators                                                                                                        | high     | Low on IoT, though some devices hard-code 8.8.8.8, which the baseline absorbs | 0.2     |
| `answer-drift`    | A known vendor name suddenly resolves into a different ASN/country                                              | T2 (+ASN DB) | Learned answer ASNs per qname                                                                                                                                    | high     | Medium (CDN changes); could indicate DNS hijack or spoofing                   | 0.4     |
| `dns-rebinding`   | Public domain resolving to a private/loopback address                                                           | T2           | RFC1918/loopback/link-local in answers for a public name                                                                                                         | high     | Low                                                                           | 0.2     |
| `fast-flux`       | Many A records, very low TTL, many ASNs                                                                         | T2           | Answer diversity × TTL score                                                                                                                                     | high     | Medium                                                                        | 0.4     |
| `young-domain`    | Domain registered recently                                                                                      | T2           | Host-supplied indicator type `young-domain`. Once per registrable family per device per 24 h. Shares `dedupGroup` `indicator` with `threat-intel-match`. Shadow. | medium   | Medium. The host chooses the list                                             | 0.8     |

## B6. Encrypted-traffic metadata (TLS/QUIC)

These read handshake metadata only. Nothing is decrypted.

| Detector                 | Behavior                                                                                            | Input | Rule                                                           | Severity | Risk                                                     | Release |
| ------------------------ | --------------------------------------------------------------------------------------------------- | ----- | -------------------------------------------------------------- | -------- | -------------------------------------------------------- | ------- |
| `new-client-fingerprint` | Device starts using a TLS client stack it never used (new malware process, firmware swap)           | T3    | Per-device JA4 set                                             | high     | Low on single-purpose IoT, medium after firmware updates | 0.4     |
| `cert-change`            | Known SNI now presents a cert from a different issuer, self-signed, or expired                      | T3    | Learned issuer/fingerprint per SNI                             | high     | Low; strong MITM signal                                  | 0.4     |
| `sni-missing`            | TLS without SNI to a non-baseline destination                                                       | T3    | Flag                                                           | medium   | Medium                                                   | 0.4     |
| `sni-ip-mismatch`        | SNI claims a vendor name but the IP never resolved for it (domain fronting, hard-coded C2). Shadow. | T2+T3 | Join of recent A answers, cap 64 names and 8 addresses, 1 hour | high     | Medium (CDNs)                                            | 0.9     |
| `tls-on-odd-port`        | TLS to a port the device never used for TLS                                                         | T1+T3 | Port set per protocol                                          | medium   | Low                                                      | 0.4     |
| `cleartext-regression`   | Device that always used TLS starts sending HTTP/MQTT/Telnet in clear                                | T1/T3 | Learned per-dst TLS share                                      | high     | Low; downgrade attack or tampered firmware               | 0.4     |

**Fingerprint licensing.** JA4 (TLS client) is BSD-3-Clause. JA4S, JA4H, JA4X, JA4SSH, JA4T and JA4D carry the FoxIO License 1.1, which is aimed at academic, internal business and research use. Core accepts any JA4 string the host supplies and never computes the other JA4+ variants itself. **Before shipping a commercial product that computes JA4+ beyond JA4, get legal review.**

**ECH caveat.** Encrypted Client Hello hides SNI. As ECH spreads, `sni-*` detectors lose coverage; `cert-change` and `new-client-fingerprint` remain.

## Network layers

Detection is layered by what the gateway can actually see. The library does not decrypt TLS, does not inject packets, and does not block traffic. Each row stays off until the host enables that tier and sends that event type. Default tiers are still `['T0']`.

| Layer                          | Host sends                    | 0.4 reports                                                                                                                                                                                                                                                               |
| ------------------------------ | ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Link (T4)                      | `arp`, `dhcp`, `ra`           | Address claims, rogue DHCP or router advertisements, discover floods                                                                                                                                                                                                      |
| Flow (T1)                      | `flow`                        | Scans, volume, beacons, tunnels, brute force, peer-to-peer shape, a long control session followed by short bursts, LAN traffic that follows inbound bytes                                                                                                                 |
| DNS (T2)                       | `dns`                         | Name generation, tunnels, rebinding, fast-flux, an answer that moves to a new ASN, ad-network names the host listed                                                                                                                                                       |
| TLS metadata (T3)              | `tls`, `http`                 | A new JA4 string, a certificate issuer change, a handshake with no SNI, TLS on a new port, a return to cleartext, a browser JA4 on a device that is not a browser, TLS 1.0/1.1 or a self-signed or expired certificate. JA4 is an opaque string. Core does not compute it |
| Building and app (T5)          | `app`                         | A new master, a new write target, a stop or silence command, a setpoint outside the learned range, write and error bursts, Who-Is sweeps, a second owner for a BACnet instance, MQTT wildcards and new topics, ONVIF user or firmware changes                             |
| Fleet (T0, needs many devices) | summaries plus `setPeerGroup` | One device using a domain family the rest of its group does not, or three devices hitting the same new destination inside 10 minutes                                                                                                                                      |

`browserJa4` is a host-supplied list of browser JA4 strings, at most 32. Ad domains are indicators of type `ad`. Neither list ships inside the package.

## B7. Link layer and local network

Needs T4. These protect the network, not just one device's traffic, so many report the **attacker MAC**, not the victim.

| Detector                  | Behavior                                                                                   | Rule                                                                     | Severity | Risk                                              | Release |
| ------------------------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------ | -------- | ------------------------------------------------- | ------- |
| `new-device`              | Unknown MAC joins                                                                          | First event for unseen ID after engine has been running `> learnMs`      | medium   | Low                                               | 0.2     |
| `arp-spoof`               | IP ↔ MAC binding changes, or one MAC claims many IPs, or gateway IP claimed by another MAC | Binding table with history                                               | critical | Low (DHCP reassignments handled via lease events) | 0.3     |
| `gratuitous-arp-flood`    | Gratuitous ARP storm                                                                       | Rate                                                                     | high     | Low                                               | 0.3     |
| `rogue-dhcp`              | DHCP OFFER/ACK from a server that is not the configured one                                | Allowed server set                                                       | critical | Very low                                          | 0.3     |
| `dhcp-starvation`         | Many DISCOVERs from random MACs                                                            | Unique MAC rate                                                          | high     | Low                                               | 0.3     |
| `rogue-ra`                | IPv6 Router Advertisement from an unexpected router                                        | Allowed RA sources                                                       | critical | Very low                                          | 0.3     |
| `identity-change`         | Same MAC, different DHCP fingerprint (option 55 list, vendor class, hostname) or JA4T      | Learned host-supplied `dhcp.fingerprint` per MAC                         | high     | Low; signals MAC cloning or firmware swap         | 0.5     |
| `mac-randomization-churn` | Many short-lived MACs with the same DHCP fingerprint. Shadow.                              | Fingerprint → MAC set, 5 MACs in 1 hour, cap 256 fingerprints and 8 MACs | info     | Phones do this legitimately; report, don't alarm  | 0.9     |
| `discovery-spoof`         | mDNS/SSDP announcements claiming another device's name. Shadow.                            | Name ↔ MAC table, cap 5,000. The first MAC wins                          | high     | Low                                               | 0.9     |

## B8. Policy and allowlists

| Detector           | Behavior                                                                            | Input | Rule                                                                                                                                              | Severity | Release |
| ------------------ | ----------------------------------------------------------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ------- |
| `policy-violation` | Host-declared rules broken, e.g. "camera: WAN only to *.vendor.com:443"             | any   | Declarative rule set: allow/deny by dst, domain family, port, proto, direction, hours                                                             | per rule | 0.2     |
| `mud-violation`    | Traffic outside the device's **Manufacturer Usage Description** (RFC 8520). Shadow. | T1+T2 | Host fetches and verifies the MUD file and passes the parsed ACL via `loadMud`; engine checks flows against it. No ACL means quiet. Cap 64 allows | high     | 0.9     |
| `zone-violation`   | Device crosses a network zone boundary (IoT VLAN → main LAN)                        | T1    | Host tags IP ranges as zones                                                                                                                      | high     | 0.3     |

**MUD reality check.** MUD is a published IETF standard, but deployments are still early: a survey of real implementations found mostly proof-of-concept systems, with gaps such as no rules for lateral movement within a network, and MUD URLs that a compromised device could forge over DHCP or LLDP. Treat MUD as an extra input when available, never as the main detection method.

## B9. Fleet and peer comparison

These need the host to aggregate events from many devices (one big gateway, or a central service fed by many gateways).

| Detector                   | Behavior                                                                               | Rule                                                                                                      | Severity                                                                                                                                                              | Release |
| -------------------------- | -------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `peer-divergence`          | One device behaves unlike others of the same model                                     | Compare device's destination families, ports, volume band to peer-group consensus (≥ 5 peers)             | high                                                                                                                                                                  | 0.4     |
| `fleet-wave`               | Many devices hit the same new destination within minutes                               | Count devices per new dst per 10 min                                                                      | **Ambiguous by design.** Vendor update (suppress) or worm (escalate). Output `fleet-wave` with `data.peersAffected`, `data.sameGroup`; host decides. Default `medium` | 0.4     |
| `fleet-baseline-poisoning` | An imported fleet baseline contains destinations no peer ever learned locally. Shadow. | Compare import vs local peers. Quiet when no local peer has a learned family. Cap 1,000 compared families | high                                                                                                                                                                  | 0.9     |

## B10. Hard rules — fire during learning too

The biggest weakness of learn-then-watch is that a device compromised before or during learning teaches the engine that the compromise is normal. These detectors ignore learning state:

`threat-intel-match`, `horizontal-scan` on telnet/ADB/TR-069 ports, `packet-flood`, `reflection-participation`, `brute-force-out`, `dns-tunnel`, `rogue-dhcp`, `rogue-ra`, `arp-spoof` on the gateway IP, `inbound-from-wan` on telnet/ADB, `policy-violation`, `adb-exposure`, `proxy-relay`, `blockchain-c2`, `supply-chain-suspect`, `ot-dangerous-op`, `ot-wan-exposure`, `onvif-config-change`, `cryptomining`, `spam-relay`, `tftp-activity`, `src-spoof`, `class-violation`.

In addition, during learning the engine emits **learning quality warnings** with the exact code `SUSPICIOUS_LEARNING` and `{ device, reason, ts }`, at most once per device per reason. Reasons and defaults (new in 0.5; the existing ad-hoc learning warnings are renamed to this code):

| `reason`                  | Fires when                                                                                                                                   |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `family-churn`            | more than 20 new destination families in one UTC day, after the device's second learning day                                                 |
| `gre`                     | any GRE flow                                                                                                                                 |
| `telnet-out`              | any outbound TCP 23 or 2323                                                                                                                  |
| `nxdomain-burst`          | the `nxdomain-burst` condition is met while learning                                                                                         |
| `adb`                     | any TCP 5555 connection to or from the device                                                                                                |
| `proxy-shape`             | `proxy-relay`, `proxy-backconnect` or `p2p-pattern` conditions met while learning                                                            |
| `identity-change`         | a known MAC presents a different DHCP fingerprint; the first fingerprint is kept                                                             |
| `ramp`                    | mean bytes per active window in the last third of learning > 3 × the mean in the first third, with at least 100 active windows in each third |
| `late-family-burst`       | more than 50% of learned families were first seen in the last 10% of the learning span                                                       |
| `beacon-born-in-learning` | a destination that meets the `new-beacon` periodicity test was first contacted after 50% of the learning span                                |

These do not alert. They set `stats().learningQuality[device].ready = false`. `lock()` on a device that is not `ready` still works but emits `warning` `LOCKED_UNREVIEWED`, so a host UI can ask the operator to confirm.

## B11. Engine integrity

| Detector      | Behavior                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Severity | Release |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------- | ------- |
| `input-gap`   | Whole input pipeline goes quiet (log rotation broke, adapter died). A silent detector is worse than none because everyone assumes it is watching                                                                                                                                                                                                                                                                                                                                                                   | high     | 0.2     |
| `clock-jump`  | Event timestamps jump backward, or forward by more than `maxForwardMs` (default 36 h). A 1 h forward threshold would flag every device that sleeps overnight, so the shipped default is the gap that is longer than a normal off period.                                                                                                                                                                                                                                                                           | medium   | 0.2     |
| `state-cap`   | A device hit memory caps; detection degraded for it                                                                                                                                                                                                                                                                                                                                                                                                                                                                | medium   | 0.2     |
| `alert-storm` | > N anomalies/minute per device; further anomalies from that device are not emitted until the next minute. Default N is 1000.                                                                                                                                                                                                                                                                                                                                                                                      | medium   | 0.2     |
| `tier-silent` | An armed tier (one that has produced at least one event) has produced none for its own silence limit while another armed tier has produced an event within `tierSilentMs` (default 6 h). `tierSilentByTier` defaults T4 to 26 h. A tier that has never been seen does not alert. A tier listed in `tiers` that still has no events when time reaches the first event plus `learnMs` emits warning `TIER_NEVER_SEEN` once. That warning is not an anomaly. Reports which detectors are blind. Evaluated in `tick()` | high     | 0.5     |

**`went-silent` fix (0.5).** Evaluation moves to `tick()`. At each tick, for each watching device: if the watermark is inside one of the device's learned active hours, and `watermark - lastEventTs > factor × learnedMaxGap`, alert once until the device sends again. Because the clock is the watermark, not `Date.now()`, a process restarted months later does not page every device. The old event-based path is removed. The benign matrix must still pass (WP-2).

### Defaults shipped in 0.2

These are the tunables the 0.2 detectors use when the host does not override them. Changing one is a minor version bump.

| Detector                                          | Default                                                                                           | Meaning                                                                                   |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `new-domain-family`                               | 3 new families / window                                                                           | Same cap shape as `new-destination`                                                       |
| `horizontal-scan`                                 | 20 hosts, or 10 on ports 23, 2323, 5555, 7547 during learning                                     | Unique destinations per port per window                                                   |
| `vertical-scan`                                   | 15 ports                                                                                          | Unique ports per destination per window                                                   |
| `failed-connection-ratio`                         | 20 attempts and 80% failed                                                                        | TCP outcomes `rejected`, `no-response`, `reset`                                           |
| `packet-flood`                                    | 500 packets and under 100 bytes/packet                                                            | Hard rule                                                                                 |
| `reflection-participation` / `coap-amplification` | reply/request byte ratio > 3 and at least 300 bytes out                                           | UDP source ports 123, 1900, 3702, 5353, 5683 toward a public address                      |
| `went-silent`                                     | 3 × the longest learned gap that is under 6 h and does not skip an active hour                    | `tick()`: once, when `now` is inside a learned active hour and the gap exceeds that limit |
| `nxdomain-burst`                                  | 10, or 3 × the learned maximum                                                                    | Per window                                                                                |
| `spam-relay`                                      | more than 10 outbound SMTP connections in an hour, or any SMTP from a device that never sent mail | Hard rule for the burst                                                                   |
| `input-gap`                                       | 24 h with no events, and the gap is still inside the history window                               | Evaluated in `tick()`. A tick at the watermark does not page                              |
| `clock-jump`                                      | backward by more than `reorderMs` (default 0), or forward more than 36 h                          | See the table above                                                                       |
| `alert-storm`                                     | 1000 anomalies / device / minute                                                                  |                                                                                           |

`bogon-destination` uses the IANA special-purpose ranges (private, loopback, link-local, CGNAT, documentation, multicast, reserved) and only when `direction` is `out`. Its default severity is `info`. On the IoT-23 malware capture it had zero unique detections and 307 false positives at medium (`eval/results/iot23-malware/iot23.md`). Those no longer count toward the medium false-positive rate. A host that still wants that page sets `detectors['bogon-destination'].severity` to `medium`. `new-domain-family` uses a bundled multi-label public-suffix snapshot; single-label TLDs use the last two labels. An address, and any name that starts with four dotted decimal octets, has no family. Refresh the snapshot with `scripts/update-psl.mjs`. `went-silent` prints the limit in minutes when it is under an hour.

### Defaults shipped in 0.3

| Detector                             | Default                                                                                        | Meaning                                                                                                                                   |
| ------------------------------------ | ---------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `class-violation`                    | class JSON in `src/data/classes/`                                                              | A plug is over 6 registrable domains or 2 MB uploaded in an hour. A thermostat is over 1 MB/hour. No class is set until `setDeviceClass`. |
| `proxy-relay`                        | 6 consumer domains and 2 categories in one hour                                                | Shopping, social, and ticketing names shipped in `consumer.json`                                                                          |
| `brute-force-out` / `brute-force-in` | 15 short connections                                                                           | Ports 22, 23, 3389, 554, 1883, 8080, under 2 s and under 2 KB                                                                             |
| `lan-sweep`                          | 20 local targets / window                                                                      | ICMP to a local address, or ARP requests                                                                                                  |
| `slow-exfil`                         | CUSUM after 6 hourly samples, limit `max(5 × mean, 1 MB)`                                      | Grows when an hour is more than twice the learned upload                                                                                  |
| `connection-churn`                   | 50 connections, or 3 × the learned max                                                         | Per window                                                                                                                                |
| `new-beacon`                         | 20 connections, MAD/median ≤ 0.25, size ratio ≤ 3                                              | Only destinations absent from the baseline                                                                                                |
| `long-connection`                    | 10 minutes, or the learned 99th percentile                                                     | To a destination that was not learned                                                                                                     |
| `dga`                                | 5 suspicious labels / window                                                                   | Entropy, English bigrams, and vowel or digit ratio. One odd name does not alert                                                           |
| `dns-tunnel`                         | combined score ≥ 3                                                                             | Long label, high entropy, many names under one parent, TXT/NULL/CNAME, or > 30 queries                                                    |
| `gratuitous-arp-flood`               | 30 / window                                                                                    |                                                                                                                                           |
| `dhcp-starvation`                    | 20 discovering MACs / window                                                                   | Counted across the LAN, not per device                                                                                                    |
| `arp-spoof`                          | gateway claim always; other binding changes after learning; 8 addresses per MAC after learning | One LAN table. A DHCP ack updates the binding                                                                                             |
| `icmp-tunnel`                        | ≥ 200 bytes/packet                                                                             | ICMP redirects are `icmp-redirect` (`icmpType` 5)                                                                                         |
| `update-from-new-source`             | inbound > max(5 MB, learned 99th percentile) from a new host                                   |                                                                                                                                           |
| `update-over-cleartext`              | inbound ≥ 1 MB on port 80, 21, or 69                                                           |                                                                                                                                           |
| incidents                            | 30 min window, 6 h half-life                                                                   | Score weights: info 5, low 10, medium 25, high 50, critical 80. Two stages, or a score ≥ 70, is critical. `ack` halves the score          |

`setDeviceClass` accepts `camera`, `tv-box`, `thermostat`, `hvac-controller`, `plug`, `hub`, `printer`, `nas`. `lookup(ip)` is a host function; the core ships no ASN or country database. Tor relays are indicators of type `tor`. A WAN mapping is a `mapping` event (`upnp`, `nat-pmp`, or `pcp`). Chain RPC names, mining pools, and tunnel services are small static lists in `src/data/`, not a threat feed.

### Defaults shipped in 0.4

| Detector                  | Default                                                                                                                                                     | Meaning                                                                                          |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `new-client-fingerprint`  | a JA4 string absent from the learned set                                                                                                                    | High. The string is supplied by the host                                                         |
| `cert-change`             | the issuer for a known SNI changes                                                                                                                          | High                                                                                             |
| `sni-missing`             | a handshake with no SNI to an address that never presented one                                                                                              | Medium                                                                                           |
| `tls-on-odd-port`         | TLS to a destination port that was not learned                                                                                                              | Medium                                                                                           |
| `cleartext-regression`    | HTTP, FTP, Telnet, or MQTT cleartext to a destination that previously used TLS                                                                              | High. Ports 21, 23, 80, 1883 versus 443 and 8883                                                 |
| `browser-mimic`           | JA4 is in `browserJa4` and the class is set and its `allowsBrowserJa4` flag is not true (true on `tv-box`, `nas`, `hub`, `smart-tv`)                        | High. No class, or an empty browser list, stays quiet                                            |
| `posture-weak-tls`        | `TLSv1.0`, `TLSv1.1`, `SSLv3`, `SSLv2`, a self-signed certificate, or `notAfter` before the event time                                                      | Low. This is posture, not an attack                                                              |
| `proxy-backconnect`       | one flow lasting at least 60 s, then at least 8 flows of at most 2 s within 5 s                                                                             | Critical                                                                                         |
| `lan-via-proxy`           | a LAN flow within 1 s of an inbound flow that carried bytes                                                                                                 | Critical                                                                                         |
| `p2p-pattern`             | at least 30 peers on a port above 1024, and at least 30% of them inbound, in one window                                                                     | High                                                                                             |
| `credential-stuffing-out` | at least 15 short port-443 sessions to different names in one window                                                                                        | High. Duration at most 3 s                                                                       |
| `ad-fraud`                | at least 5 names in one window that match an `ad` indicator                                                                                                 | Medium. No indicator list means no alert                                                         |
| `quic-new`                | UDP port 443 to a destination that was not learned                                                                                                          | Medium                                                                                           |
| `beacon-change`           | the last 8 gaps have a median more than twice the learned median                                                                                            | Medium. Learning stores a median after 4 gaps                                                    |
| `answer-drift`            | a name's answer ASN, or the address when no lookup is set, changes. Keys seen while learning accumulate, up to 8, instead of keeping only the latest lookup | High                                                                                             |
| `fast-flux`               | at least 8 distinct A answers for one name in one window, and a TTL of at most 60 s                                                                         | High                                                                                             |
| `ot-value-out-of-range`   | a numeric write outside the learned min/max after 3 samples                                                                                                 | Critical                                                                                         |
| `ot-write-rate`           | more writes in a window than `max(10, 3 × learned max)`                                                                                                     | High                                                                                             |
| `ot-recon`                | more than 10 discovery targets in a window                                                                                                                  | High. `Who-Is`, `Who-Has`, Modbus `fc43`, or a flow to 47808, 502, 102, 44818, 20000, 1911, 4911 |
| `ot-error-burst`          | more than 10 `error` or `reject` results in a window                                                                                                        | Medium                                                                                           |
| `mqtt-publish-rate`       | more than 30 publishes in a window                                                                                                                          | Medium                                                                                           |
| `peer-divergence`         | a domain family held by fewer than half of at least 5 peers in the same group                                                                               | High. No group means no alert                                                                    |
| `fleet-wave`              | 3 devices see the same destination for the first time inside 10 minutes                                                                                     | Medium. `data.peersAffected` and `data.sameGroup`. One device never alerts                       |

`ot-new-master`, `ot-write-new`, `ot-dangerous-op`, `ot-spoof`, `mqtt-wildcard-subscribe`, `mqtt-topic-new`, and `onvif-config-change` alert on the first new master, write key, dangerous op, second owner, wildcard subscription, topic prefix, or ONVIF `SetUser` / `SetNetworkInterfaces` / `SetSystemFactoryDefault` / `UpgradeSystemFirmware`. Dangerous operations and ONVIF config changes also fire during learning.

### Defaults shipped in 0.5

| Detector                    | Default                                                                        | Meaning                                                             |
| --------------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------- |
| `stream-to-new-destination` | no alert for a destination `egress-flood` already reported in that same window | The byte-ratio guard is gone. A one-way UDP RTP upload still alerts |

### Defaults shipped in 0.8 (early shadow)

All three ship `mode: 'shadow'` and `defaults.enabled: true`. None is a hard rule. The engine does not run them, create their state, or export them unless `shadow` is `true`, `shadow` lists the id, or `detectors[id].enabled` is set (D-34). A pilot sets `shadow: true`. Without that, these rows cannot be promoted.

`exploit-probe-http`

- Data file `src/data/http-probes.json`.
- paths: `/GponForm/diag_Form`, `/boaform/admin/formPing`, `/setup.cgi?next_file=netgear.cfg&todo=syscmd`, `/shell?`
- markers: `$(`, a backtick, `;wget `, `;curl `, `|sh`, `;sh `, `&&wget`, `/bin/busybox`, `/bin/sh`, `chmod 777`, `tftp -g`
- Match by substring after one safe percent-decode. An invalid escape is left as is and never throws. A bare `;`, `|`, `&`, or `$` never matches on its own.
- Severity: direction `out` = critical, `in` = low, `in` with status 200–299 = high, missing direction = medium.
- Dedup: once per (device, direction, path without query, matched entry) per 24 h of event time. Cap 1,000 keys per device, LRU.
- A new path or marker needs a source line in Appendix B.
- `;jsessionid=`, `/cgi-bin/luci/;stok=`, and `?q=a%7Cb%24c` must not match.

`young-domain`

- Indicator type `young-domain`, domain-suffix match, expired indicators ignored.
- Once per registrable family per device per 24 h. Cap 1,000 families per device, LRU.
- `dedupGroup` `indicator`, shared with `threat-intel-match`.
- No list loaded means no alert. `expiresTs` about 30 days after registration is the host's choice.

`ttl-anomaly`

- A TTL under 16 is ignored. 16–64 maps to bucket 64, 65–128 to 128, 129–255 to 255.
- Skipped destinations: `224.0.0.0/4`, `255.255.255.255`, `169.254.0.0/16`, `ff00::/8`, `fe80::/10`.
- Learn the bucket set per device. Arm only after `minSamples` 20 learned packets with a TTL. Unarmed means quiet.
- While watching, alert on a bucket that was not learned, once per bucket per device.
- mDNS (TTL 255 to `224.0.0.251`) and SSDP (TTL 2–4 to `239.255.255.250`) never alert. A device seen as 64 and 63 stays in bucket 64.

#### Multicast and broadcast destinations

A flow whose destination is in `224.0.0.0/4`, `255.255.255.255`, or `ff00::/8` is a group send, not a peer contact. Every T1 detector that counts or learns peers, hosts, destinations, or listening ports skips those flows. That set is at least `posture-listening-risky`, `lan-lateral`, `fan-out`, `horizontal-scan`, `vertical-scan`, `new-destination`, `new-port`, and `lan-sweep`, plus any other detector WP-10.2's measurement names. `posture-listening-risky` counts a port only when the device is the responder: direction `in`, or direction `lan` with `dstIp` equal to the device's own address. Sending to port 1900 is not listening on 1900. The skip is one shared helper, `isGroupDst`. `reflection-participation`, `coap-amplification`, and `ttl-anomaly`'s own destination skip keep their current behavior.

## B12. Residential proxy and "proxyware" — the main IoT threat of 2025–26

The threat has moved past Mirai-style DDoS. Today, compromised IoT devices are mostly rented out as **residential proxies**:

- In June 2025, the FBI warned that BADBOX 2.0 had put millions of TV boxes, projectors, car infotainment units and picture frames into a botnet. Infection happened **before purchase** or during setup, and the devices are sold as proxy endpoints.
- In 2026, Kimwolf spread through proxy networks **back into the victims' own LANs**, reaching Android boxes that leave ADB open on port 5555. To get around proxy providers' private-address blocks, it pointed DNS names at private or 0.0.0.0 addresses.

| Detector                         | Behavior                                                                                                                                                | Input | Rule                                                                                                                       | Severity | Release |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- | -------------------------------------------------------------------------------------------------------------------------- | -------- | ------- |
| `proxy-relay`                    | Device relays third-party traffic: destination diversity explodes into popular consumer sites (shopping, social, ticketing) unrelated to its function   | T1/T2 | Unique registered domains per hour vs baseline × category entropy; inbound control session + outbound fan-out to web ports | critical | 0.3     |
| `browser-mimic`                  | A non-browser device (camera, thermostat, TV box backend) emits browser-class TLS fingerprints                                                          | T3    | JA4 matched against a host-supplied set of browser fingerprints; flag when device class ≠ browser-capable                  | high     | 0.4     |
| `proxy-backconnect`              | Long-lived control connection to a proxy-provider endpoint, followed by many short outbound flows that track its activity                               | T1    | Correlate: 1 persistent session + bursts of new flows within seconds of control traffic                                    | critical | 0.4     |
| `lan-via-proxy`                  | Traffic **from WAN-originated sessions** reaching LAN devices (proxy tunneling into the home)                                                           | T1    | Flows to `direction: 'lan'` targets that start within ms of inbound bytes on a proxy session                               | critical | 0.4     |
| `adb-exposure`                   | Any connection to TCP 5555 on a LAN device, from LAN or WAN                                                                                             | T1    | Hard rule. Plus `posture` report if device listens on 5555                                                                 | critical | 0.2     |
| `private-answer-for-public-name` | Public domain resolves to RFC 1918 / 0.0.0.0 (Kimwolf's blocklist bypass)                                                                               | T2    | Same as `dns-rebinding`, includes 0.0.0.0 and `::`                                                                         | high     | 0.2     |
| `blockchain-c2`                  | IoT device queries Ethereum/other chain RPC endpoints or ENS resolution services (C2 address lookup that survives domain takedowns, used by Kimwolf v7) | T2/T3 | Indicator set of public RPC endpoints; any hit from a device whose class is not wallet/node                                | high     | 0.3     |
| `supply-chain-suspect`           | Device begins proxy/ad/C2 behavior **from its very first hour** (preinstalled malware)                                                                  | T1–T3 | Hard-rule evaluation of B12 detectors during learning + `device-class` priors (§B19)                                       | critical | 0.3     |

## B13. Building automation and OT protocols

Building-management servers are a stated target market, so this group is not optional. BACnet and Modbus have **no authentication** in common deployments: anyone who can send packets can write setpoints, stop equipment or reflash controllers.

| Detector                | Behavior                                                                                                                                                                      | Input | Rule                                                                                                                                  | Severity | Release |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------- | -------- | ------- |
| `ot-new-master`         | A host that never talked to a controller now does (new Modbus master, new BACnet client)                                                                                      | T1/T5 | Per-controller client set                                                                                                             | critical | 0.4     |
| `ot-write-new`          | Write operation from a client that only ever read, or to an object/register never written: Modbus FC 5/6/15/16, BACnet `WriteProperty` / `WritePropertyMultiple`              | T5    | Learned (client, op, target) set                                                                                                      | high     | 0.4     |
| `ot-dangerous-op`       | `ReinitializeDevice`, `DeviceCommunicationControl` (silences a controller), `AtomicWriteFile` (program/firmware write), Modbus FC 8 diagnostics, S7 STOP/PLC program download | T5    | Hard rule, always alert; host can allow during maintenance windows                                                                    | critical | 0.4     |
| `ot-value-out-of-range` | Setpoint written outside learned min/max (e.g. chiller setpoint to 40 °C)                                                                                                     | T5    | Per (target) learned range + host-declared physical limits                                                                            | critical | 0.4     |
| `ot-write-rate`         | Sudden burst of writes (rapid on/off cycling can damage motors and compressors)                                                                                               | T5    | Writes/window vs baseline                                                                                                             | high     | 0.4     |
| `ot-recon`              | BACnet `Who-Is` / `Who-Has` sweeps, Modbus FC 43 (read device identification), scans of 47808/502/102/44818/20000/1911/4911                                                   | T1/T5 | Unique targets per window                                                                                                             | high     | 0.4     |
| `ot-spoof`              | BACnet `I-Am` for a device instance ID already owned by another MAC/IP                                                                                                        | T5    | Instance ID ↔ address table                                                                                                           | critical | 0.4     |
| `ot-wan-exposure`       | OT protocol traffic crossing to/from WAN, BACnet BBMD foreign-device registration from a public IP                                                                            | T1    | Direction + port                                                                                                                      | critical | 0.3     |
| `ot-error-burst`        | Spike in protocol exceptions/rejects (fuzzing, wrong-register probing)                                                                                                        | T5    | Error rate vs baseline                                                                                                                | medium   | 0.4     |
| `ot-schedule-drift`     | Writes outside the learned operating schedule. Shadow.                                                                                                                        | T5    | Hour-of-week profile per (client, op), cap 32 pairs. Fires when the pair has at least 4 learned hours and this hour was never learned | medium   | 0.9     |

## B14. IoT application protocols (MQTT, CoAP, RTSP/ONVIF)

| Detector                    | Behavior                                                                                                                              | Input | Rule                                                                                                                                           | Severity | Release |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ------- |
| `mqtt-new-broker`           | Device connects to an MQTT broker it never used (1883/8883)                                                                           | T1    | Destination set by port                                                                                                                        | high     | 0.2     |
| `mqtt-wildcard-subscribe`   | `SUBSCRIBE` to `#` or broad `+/…` wildcards (harvesting every device's messages)                                                      | T5    | Topic pattern check                                                                                                                            | high     | 0.4     |
| `mqtt-topic-new`            | Publish/subscribe to topics outside the learned set, especially `cmd`/`ota`/`config` paths                                            | T5    | Topic-prefix set                                                                                                                               | medium   | 0.4     |
| `mqtt-publish-rate`         | Publish flood or sudden payload-size jump                                                                                             | T5    | Rate/size bands                                                                                                                                | medium   | 0.4     |
| `coap-amplification`        | Device answering CoAP (5683/udp) from WAN with large responses                                                                        | T1    | Reflection logic of `reflection-participation`                                                                                                 | critical | 0.2     |
| `stream-to-new-destination` | Camera media stream (RTSP 554, RTP, or sustained high-rate upload) starts going to a non-baseline host — someone is watching the feed | T1/T5 | Upload above 1 MB, or destination port 554, to a new host. Suppressed when `egress-flood` fires for the same device and `dstIp` in that window | critical | 0.3     |
| `onvif-config-change`       | ONVIF `SetUser`, `SetNetworkInterfaces`, `SetSystemFactoryDefault`, firmware upgrade from non-baseline client                         | T5    | Hard rule                                                                                                                                      | critical | 0.4     |

## B15. Device monetization abuse

| Detector                  | Behavior                                                                                                                 | Input    | Rule                                                                                                                                                                          | Severity | Release |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------ | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ------- |
| `cryptomining`            | Device joins a mining pool                                                                                               | T1/T2/T5 | Stratum JSON-RPC (`mining.subscribe` / `mining.authorize`) when cleartext; pool-domain indicators; long-lived low-volume session with steady small periodic upstream messages | high     | 0.3     |
| `spam-relay`              | Outbound SMTP (25) from a device that never sent mail                                                                    | T1       | Port set; hard rule above 10 connections/hour                                                                                                                                 | high     | 0.2     |
| `ad-fraud`                | Hidden ad traffic: many ad-network / tracker domains from a device with no screen, or at night from a TV box that is off | T2       | Host-supplied ad-domain indicator set × activity hours                                                                                                                        | medium   | 0.4     |
| `credential-stuffing-out` | Many login POSTs to many different sites (device used as a stuffing proxy)                                               | T1/T3    | Short TLS sessions with similar sizes to many unrelated domains                                                                                                               | high     | 0.4     |

## B16. Remote access, tunnels and covert channels

| Detector              | Behavior                                                                                                                                                  | Input | Rule                                                                                                                | Severity | Release |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------------- | -------- | ------- |
| `tunnel-service`      | Device connects to tunnel/remote-access services (ngrok, Cloudflare Tunnel, Tailscale/ZeroTier coordinators, remote-desktop relays) never in its baseline | T2    | Indicator domain families                                                                                           | high     | 0.3     |
| `vpn-protocol`        | New WireGuard (UDP, fixed 148-byte handshake initiation), OpenVPN, IPsec (500/4500, ESP), or SSH session from a device that never used one                | T1    | Port/proto + handshake-size heuristics                                                                              | high     | 0.3     |
| `icmp-tunnel`         | ICMP echo with large or highly variable payloads, or ICMP volume far over ping norms                                                                      | T1    | Bytes/packet and variance on ICMP                                                                                   | high     | 0.3     |
| `ipv6-tunnel`         | 6in4 (IP proto 41), Teredo (UDP 3544), 6to4 appearing on an IPv4-only device                                                                              | T1    | Protocol set                                                                                                        | high     | 0.3     |
| `quic-new`            | QUIC (UDP 443) from a device that never used it, to a non-baseline host                                                                                   | T1    | Port+proto set                                                                                                      | medium   | 0.4     |
| `ntp-rogue`           | Device syncs time from a non-baseline NTP server (time manipulation breaks cert checks and logs)                                                          | T1    | UDP 123 destination set                                                                                             | medium   | 0.3     |
| `reverse-shell-shape` | Interactive-looking session: small packets both directions, human-paced timing, to a non-baseline host. Shadow.                                           | T1    | At least 8 packets each way, 40–200 bytes per packet, duration at least 30 s, once per destination per hour, cap 64 | high     | 0.9     |

## B17. Firmware updates and supply chain

| Detector                 | Behavior                                                                                                                                   | Input       | Rule                                                                                             | Severity | Release |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ | ----------- | ------------------------------------------------------------------------------------------------ | -------- | ------- |
| `update-from-new-source` | Large inbound download (> learned p99) from a host outside the baseline                                                                    | T1          | Size × destination                                                                               | high     | 0.3     |
| `update-over-cleartext`  | Large binary-sized download over plain HTTP/FTP/TFTP (tamperable in transit)                                                               | T1/T3       | Port + size                                                                                      | medium   | 0.3     |
| `post-update-drift`      | Many detectors fire within 24 h after a large download: either a legitimate firmware update (offer one-click `relearn`) or a malicious one | correlation | Incident rule: `update-*` anomaly + ≥ 3 new-behavior anomalies → incident with both explanations | high     | 0.3     |
| `tftp-activity`          | Any TFTP (69/udp) to WAN — common malware download path on routers/cameras                                                                 | T1          | Hard rule                                                                                        | high     | 0.2     |

## B18. IP-layer spoofing and integrity

| Detector              | Behavior                                                                                               | Input                | Rule                                                                                                                                    | Severity | Release |
| --------------------- | ------------------------------------------------------------------------------------------------------ | -------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | -------- | ------- |
| `src-spoof`           | Packets from a device with a source IP that is not its lease (spoofed floods)                          | T1+T4                | Flow srcIp vs DHCP lease / ARP binding                                                                                                  | critical | 0.3     |
| `ttl-anomaly`         | Device's outbound TTL/hop-limit changes (different OS stack or packets crafted by raw-socket tools)    | T1 (needs TTL field) | Initial-TTL bucket 64, 128, or 255. Multicast, broadcast, and link-local destinations are skipped. See Defaults shipped in 0.8. Shadow. | medium   | 0.8     |
| `llmnr-nbns-poison`   | Device answering LLMNR (5355) / NBNS (137) / mDNS queries for names it does not own. Shadow.           | T2                   | Optional `dns.port` of 5355 or 137 plus a NOERROR answer. Names learned while learning, cap 256. Events without `port` stay quiet       | high     | 0.9     |
| `icmp-redirect`       | ICMP redirects on the LAN from a non-router host                                                       | T1                   | Hard rule                                                                                                                               | high     | 0.3     |
| `dns-answer-mismatch` | Device receives DNS answers from an IP other than the resolver it queried (off-path spoofing). Shadow. | T2                   | Optional `dns.from`. Quiet when `from` is absent or equal to `resolver`                                                                 | high     | 0.9     |

## B19. Posture and device-class priors

Posture findings are **not attacks**. They report weaknesses that make attacks likely. Severity `info`/`low`. They are cheap and very useful to a product selling to homeowners or building managers.

| Detector                  | Finding                                                                                  | Input | Release |
| ------------------------- | ---------------------------------------------------------------------------------------- | ----- | ------- |
| `posture-listening-risky` | Device accepts connections on 23, 2323, 5555, 7547, 1900 (UPnP), 502, 47808 from the LAN | T1    | 0.2     |
| `posture-cleartext-auth`  | Logins over Telnet/FTP/HTTP Basic to or from device                                      | T1/T3 | 0.3     |
| `posture-weak-tls`        | TLS 1.0/1.1, expired or self-signed certs on the device's own services                   | T3    | 0.4     |
| `posture-wan-exposed`     | Device reachable from WAN (port forward / UPnP)                                          | T1    | 0.2     |

**Device-class priors** fix the poisoned-learning problem that BADBOX-style supply-chain malware creates. A device that ships infected has no clean baseline to learn from. The host can tag each device with a class (`camera`, `tv-box`, `thermostat`, `hvac-controller`, `plug`, `hub`, `printer`, `nas`). The engine then applies **class expectations** from day one, independent of what the device learned:

- A plug never needs more than a handful of destination families.
- A thermostat never uploads more than ~1 MB/hour.
- Nothing except `tv-box`/`nas`/`hub`/`smart-tv` has a reason to emit browser-class JA4.
- No class except `hub`/`nas` needs inbound LAN connections. A multicast, broadcast, or link-local destination is discovery, not an inbound session.

Class files are plain JSON shipped in `src/data/classes/` and editable by the host. A violation of a class expectation is reported as `class-violation` (high) even during learning.

| Detector          | Behavior                                                     | Input | Severity | Risk                                         | Release |
| ----------------- | ------------------------------------------------------------ | ----- | -------- | -------------------------------------------- | ------- |
| `class-violation` | Traffic outside the host-assigned device class, from day one | T0    | high     | Low. No class is set until `setDeviceClass`. | 0.3     |

---

## B20. 2026 threat update (new rows for 0.5)

`identity-change` (B7) moves from 0.4 to 0.5 and `tier-silent` is in B11; both are listed there, not here, so each id has exactly one row.

What changed since spec 2.1, and what the package does about it:

- **Proxyware went mainstream on consumer TVs.** A June 2026 study of 6,038 LG webOS and Samsung Tizen apps found residential proxy SDKs in 2,058 of them (42.5 % of webOS apps, 26.9 % of Tizen apps), with Bright Data the largest SDK supplier. The SDK keeps running after the app is closed. LG and Samsung both announced restrictions in July 2026, but installed apps update slowly. Consequence: on a smart TV, proxy traffic may be user-consented and still be a LAN risk, because Kimwolf showed proxy endpoints can be used to reach the rest of the home network.
- **The big IoT botnets were disrupted but the model survived.** In March 2026 US, Canadian and German authorities took down infrastructure for Aisuru, Kimwolf, JackSkid and Mossad. In July 2026 the FBI and partners seized the NetNut residential proxy platform tied to the Popa botnet of at least two million devices. Aisuru had already shifted from DDoS-for-hire toward renting infected devices as proxies, and its C2 moved quickly under takedown pressure. Consequence: indicator lists go stale in days; behavior detectors carry the load.
- **Floods got shorter and bigger.** Aisuru peaked at 31.4 Tbps in December 2025. Arelion's 2026 report puts average attack duration at 8.9 minutes. Consequence: a flood must be detected inside one 60 s window, and the flood detector cannot assume tiny packets (D8).

| Detector            | Behavior                                                                                | Input | Rule                                                                                                                                                                                                                                                                                                                                     | Severity                                      | Risk                                                | Release |
| ------------------- | --------------------------------------------------------------------------------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------- | --------------------------------------------------- | ------- |
| `egress-flood`      | Device floods one external destination at any packet size (UDP plain, GRE, TCP ACK/SYN) | T1    | Hard rule. Per (device, dstIp) per window: `pktsOut ≥ minPkts` (default 50,000) **or** `bytesOut ≥ minBytesOut` (default 200 MB, about 27 Mbit/s for 60 s), **and** `dstIp` is public, **and** `bytesIn / bytesOut < 0.05` (one-way). While watching, also fires at `10 ×` the learned per-destination max with a floor of 5,000 packets | critical                                      | Low. Camera upload is ~15 MB/window and two-way TCP | 0.5     |
| `proxy-sdk-traffic` | Device contacts a known residential-proxy SDK control endpoint                          | T2    | Hard rule. `qname`, `dstName` or SNI matches an indicator of type `proxy-sdk` (host-supplied; core ships none). `data.consentPossible = true` when class is `smart-tv` or `tv-box`                                                                                                                                                       | medium on `smart-tv`/`tv-box`, high otherwise | Depends on the host's list                          | 0.5     |

**New device class `smart-tv`** in `src/data/classes/smart-tv.json`: browser-class JA4 allowed, inbound LAN connections not expected, up to 120 destination families per day, upload cap 50 MB/hour (same number as `tv-box`), proxy-relay and lan-via-proxy still alert. Kept separate from `tv-box` because webOS/Tizen sets and AOSP boxes have different supply-chain risk. `browser-mimic` reads `allowsBrowserJa4` from the class file. That flag is true for `tv-box`, `nas`, `hub`, and `smart-tv`.

**Changed: `packet-flood`.** Unchanged thresholds. Its `data` gains `bytesPerPacket` so an operator can see why `egress-flood` and not `packet-flood` fired. Both share `dedupGroup: 'flood'`.

### Catalog total

Counts are **generated**, never typed. `scripts/spec-coverage.mjs` parses every table in Part B whose first column is a backticked id and whose header has a `Rel` column, and writes the per-group and total counts into `docs/features.md`. It fails when:

- a row with `Rel ≤` the current core minor has no `packages/core/src/detectors/<id>.js`;
- a detector file exists with no spec row;
- a detector's `meta.rel` or default severity differs from its row.

Each detector file exports `meta: { rel, fpRisk, consumes, attack?: string[], stage?: string, dedupGroup?: string }` so the script can compare without parsing code. `consumes` is the event types `feed()` dispatches to that detector. An empty array means the detector runs on window close or an engine signal, not on `feed()`. The catalog script fails when `consumes` is missing or names an unknown event type.

## B21. Shadow detectors (new rows for 0.8)

Every row here ships `meta.mode: 'shadow'` (see 0.5 and F1). **Sev** is the severity the detector will use if it is ever promoted to live. While in shadow it emits `shadow-anomaly` at that severity, and nothing pages. Each row exists for one of two reasons: it closes a blind spot the evasion suite published (WP-9.6), or it covers a 2025–26 attack path no current row reads. Every row needs F2 primitives or a new event type from F8 or F19, so none can start before those WPs.

**Holdout rule.** Rows marked _(blind spot)_ target the published `eval/evasion/` misses. They must be developed and judged against a **separate** generator, `eval/evasion-holdout/`. Its parameters are written and committed **before** the detector code, using a different seed and different magnitudes. Tuning against `eval/evasion/` itself is still forbidden (C6.2 item 7).

| Detector                    | Behavior                                                                                                                                        | Input       | Rule                                                                                                                                                                                                                                                                                                                                                                          | Severity | Risk                                                                            | Release |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ------------------------------------------------------------------------------- | ------- |
| `slow-scan`                 | _(blind spot)_ A scan spread across many windows: 1 host or 1 port per window, so no single window crosses `horizontal-scan` or `vertical-scan` | T1          | Reads the F3 horizon ring: the 24 hourly `newPairsHll` sketches (`p = 8`, 256 bytes each) of distinct `(dstIp, dstPort)` pairs **not** in the learned set, merged on read. No state of its own beyond the learned daily max. Fires when the 24 h estimate > `max(minPairs=40, 3 × learned daily max)`. Learned daily max is a Welford max over learning days                  | high     | Low. IoT devices rarely add 40 new host/port pairs a day                        | 0.8     |
| `jitter-beacon`             | _(blind spot)_ Periodic C2 with up to ~50 % jitter, which `new-beacon` (MAD/median ≤ 0.25) misses                                               | T1          | Per non-baseline `dstIp`: log-scale inter-arrival histogram (16 buckets, base 1.5). Fires when ≥ `minCount=30` connections over ≥ 2 h, the modal 3 adjacent buckets hold ≥ 60 % of gaps, and size max/min ≤ 4. Track cap 64 destinations per device, LRU                                                                                                                      | high     | Medium: NTP, push-notification keepalives. Baseline destinations are excluded   | 0.8     |
| `multi-horizon-exfil`       | _(blind spot)_ Upload held just under the `slow-exfil` hourly limit for many hours                                                              | T1          | Two-horizon CUSUM from F2: hourly (existing) plus a 24 h horizon over hourly `bytesOut`, reference = learned hourly mean + 0.5 σ, limit `h = 8 σ` (Page CUSUM, σ from Welford). Fires when the 24 h statistic crosses `h` **and** the 24 h total > 1.5 × learned daily p99 (F2 P² quantile)                                                                                   | high     | Medium: camera event clips, cloud backups on NAS. Class prior can raise the bar | 0.8     |
| `exploit-then-download`     | Mirai/loader chain: inbound connection from a public address, then within 120 s an outbound fetch from a host never seen                        | T1          | Per device ring of the last 16 inbound public sessions. Fires on an outbound flow to a non-baseline host with `bytesIn ≥ 100 KB` within `followMs=120000` of an inbound session from a public IP. `data.inboundSrc`, `data.fetchHost`                                                                                                                                         | critical | Low on devices with no WAN exposure                                             | 0.8     |
| `ssh-brute-then-session`    | A brute force that succeeded: many short inbound auth attempts, then one long session from the same source                                      | T1          | Per (device, srcIp): count of inbound TCP 22/23/2323 sessions ≤ 3 s. Fires when ≥ 10 short ones are followed within 30 min by a session ≥ 60 s from that source. Cap 256 sources per device                                                                                                                                                                                   | critical | Very low                                                                        | 0.8     |
| `cloud-storage-exfil`       | Upload to an object-storage service the device never used (exfil that hides in trusted CDN-like domains)                                        | T1+T2       | `dstName` or DNS-joined name matches a suffix pattern in `src/data/storage.json`. Matching is on the full name, not the registrable family, because `amazonaws.com` also carries AWS IoT Core traffic that most devices use legitimately. Fires when 1 h upload to that family > `max(10 MB, 5 × learned hourly upload)` and no name matching that pattern is in the baseline | high     | Medium on `nas` and `camera` classes with cloud backup; baseline absorbs it     | 0.8     |
| `graph-new-bridge`          | A device starts talking to LAN peers in two zones it never bridged (pivot point)                                                                | T1          | Uses the F7 graph and host `zones`. Fires when a device's LAN peers span a zone pair `(a, b)` not seen in learning, and no other device bridged `(a, b)` during learning                                                                                                                                                                                                      | high     | Low, provided zones are configured. No zones means no alert                     | 0.8     |
| `graph-role-change`         | A client-only device becomes a LAN server (others start connecting to it)                                                                       | T1          | F7 graph: LAN in-degree per window. Fires when in-degree ≥ 5 and the learned max in-degree ≤ 1. `hub`, `nas`, and `smart-tv` are skipped                                                                                                                                                                                                                                      | high     | Low                                                                             | 0.8     |
| `nd-spoof`                  | IPv6 equivalent of `arp-spoof`: a Neighbor Advertisement rebinding a known IPv6 address, or claiming a router address                           | T4 (`nd`)   | Same table shape as `arp-spoof`, on scratch, cap 5,000 bindings. Router-address claim fires during learning; other rebinds fire only while watching. F8 identity ties privacy addresses to the MAC so rotation is not a rebind                                                                                                                                                | critical | Low once F8 is on; high without it (privacy addresses rotate)                   | 0.8     |
| `dhcpv6-rogue`              | DHCPv6 Advertise/Reply from a server that is not the configured or learned one                                                                  | T4 (`dhcp`) | `dhcp.v6: true` (new field, F8). Same pattern as `rogue-dhcp`: `dhcpServers` if set, else first learned server                                                                                                                                                                                                                                                                | critical | Very low                                                                        | 0.8     |
| `wifi-deauth-flood`         | Deauthentication or disassociation storm (forces reconnects, feeds evil-twin attacks)                                                           | T4 (`wifi`) | LAN-wide counter on scratch: `op: 'deauth' \| 'disassoc'` events per window ≥ `minCount=30`, or ≥ 10 for one target MAC                                                                                                                                                                                                                                                       | high     | Low. Note that 802.11w (PMF) networks reduce the real attack surface            | 0.8     |
| `evil-twin`                 | A known SSID appears behind a BSSID never learned, and a learned client associates to it                                                        | T4 (`wifi`) | Learned `ssid → bssid set` (cap 32 BSSIDs per SSID). Fires on `assoc` of a learned client MAC to an unlearned BSSID for a learned SSID. Mesh networks: the host lists its own BSSIDs in `ownBssids`                                                                                                                                                                           | critical | Medium on mesh networks without `ownBssids`                                     | 0.8     |
| `upnp-callstranger`         | UPnP `SUBSCRIBE` whose `CALLBACK` URL points to a public address (CVE-2020-12695 data-exfil and DDoS vector)                                    | T5 (`app`)  | New app proto `upnp` (F19). Fires when `op === 'SUBSCRIBE'` and the callback host in `target` is a public IP or a name with a public family                                                                                                                                                                                                                                   | critical | Very low                                                                        | 0.8     |
| `matter-new-controller`     | A new Matter controller joins a device's fabric (`AddNOC` from a node never seen), which is how a smart-home device is taken over after setup   | T5 (`app`)  | New app proto `matter` (F19). Learned set of controller node IDs per device. Fires on `op: 'AddNOC'` or `op: 'AddTrustedRootCertificate'` from an unlearned `peerIp` / node ID while watching                                                                                                                                                                                 | high     | Low. Commissioning a new controller is rare and user-initiated                  | 0.8     |
| `peer-divergence-federated` | Like `peer-divergence`, but the peer group spans several gateways via F14 summaries                                                             | T0 + F14    | Same rule as `peer-divergence`, applied to the union of local peers and imported summaries. Each summary counts as one peer however many devices it represents. Needs ≥ 3 distinct gateway ids. Deferred to WP-25. Not part of 0.8                                                                                                                                            | high     | Depends on summary freshness; stale summaries (> 7 days) are ignored            | 0.9     |

**New data file.** `src/data/storage.json` lists object-storage name patterns (for example `s3.amazonaws.com` and `s3.*.amazonaws.com`, `blob.core.windows.net`, `storage.googleapis.com`, `r2.cloudflarestorage.com`, `backblazeb2.com`). It is a static list of service endpoints, refreshed by hand, not a threat feed. It counts toward the 900 KB pack cap and the 200 KB `src/data` total.

## B22. Shadow detectors (new rows for 1.1, spec 3.3)

**Gate.** No row in this section may be built before C10 row 0.6 is ticked (0.8.1, group C). Every row ships `meta.mode: 'shadow'` and follows the 0.5 shadow rule exactly: it emits `shadow-anomaly`, never pages, and moves to `live` only with a unique detection in `eval/results/`, a false-positive rate under its C6.3 gate, and a recorded decision. **Sev** is the severity it would use if promoted. The holdout rule of B21 applies to every row that claims to close an `eval/adversary/` (G8) blind spot.

**Why these rows.** Each covers an attack path no current row reads, chosen from three gaps: (1) LAN control-plane attacks that redirect traffic without touching ARP (DHCP route injection, WPAD, RA floods, rogue Wi-Fi responders); (2) evasions of the existing DNS and TLS detectors (dictionary DGAs that pass entropy tests, CNAME cloaking, randomized ClientHellos, ECH hiding SNI); (3) OT and IoT application abuse the B13/B14 rows miss (BBMD table writes, Modbus unit sweeps, retained MQTT commands, new RTSP viewers). Three rows (`multivariate-outlier`, `sequence-surprise`, `flow-shape-change`) are the detector faces of the G5, G6 and G11 models.

| Detector                   | Behavior                                                                                                                                                  | Input                              | Rule                                                                                                                                                                                                                                                                                                                                                                                         | Severity | Risk                                                                                                             | Release |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------- | ------- |
| `dhcp-route-injection`     | DHCP option 121/249 classless static routes that pull traffic around a VPN or onto an attacker host (TunnelVision, CVE-2024-3661)                         | T4 (`dhcp.options`, `dhcp.routes`) | Learn per DHCP server the option codes it sends in OFFER/ACK. While watching, fire when an OFFER/ACK carries 121 or 249 from a server whose learned set lacks it, or when any route is a `/0` or `/1` prefix (a split default route), or when a route covers a learned public destination family of a client. Reports `serverIp` and the routes. LAN table on scratch, cap 64 servers (D-65) | high     | Low. Enterprise networks that push 121 legitimately are absorbed by the learned set                              | 1.1     |
| `wpad-hijack`              | Proxy auto-config hijack: WPAD offered by DHCP option 252 or answered over DNS by a host that never served it                                             | T2 + T4                            | Fire when a DHCP OFFER/ACK newly carries option 252 or `wpadUrl` from a server that never sent it, or when a `wpad` or `wpad.<suffix>` query gets a NOERROR answer after learning recorded only NXDOMAIN for that name. Once per (server or answer address) per 24 h (D-66)                                                                                                                  | high     | Low. Most home and building networks never answer WPAD                                                           | 1.1     |
| `ra-flood`                 | IPv6 Router Advertisement flood (CPU and address exhaustion on every IPv6 host on the segment)                                                            | T4 (`ra`)                          | LAN-wide counter on scratch: Σ `ra.count` ≥ 50 per window, or ≥ 20 distinct (`srcMac`, prefix) pairs per window. Reports the top 3 source MACs (D-67)                                                                                                                                                                                                                                        | high     | Low                                                                                                              | 1.1     |
| `karma-responder`          | Rogue access point that answers probe requests for any SSID (Karma / MANA), luring devices to auto-join                                                   | T4 (`wifi`)                        | One `bssid` sends `probe-resp` for ≥ 5 distinct SSIDs in one window. BSSIDs in `ownBssids` are skipped. Cap 256 tracked BSSIDs, LRU (D-68)                                                                                                                                                                                                                                                   | high     | Low. Real APs answer for the SSIDs they host, usually 1–4                                                        | 1.1     |
| `dictionary-dga`           | Wordlist DGAs (Suppobox and Matsnu style) that join dictionary words, which `dga` entropy and bigram tests pass as benign. Removed in 3.3.0 (decision b). | T2                                 | A leftmost label of 8–30 letters that segments fully into 2–4 words from `src/data/words.json` (dynamic programming over the label), in a registrable family the device never learned, with rcode NXDOMAIN or answer TTL ≤ 300. Fires on ≥ 8 such names per device per window (D-69)                                                                                                         | medium   | Medium per name (brand and marketing domains), low per burst because NXDOMAIN or low TTL is required             | 1.1     |
| `cname-cloak`              | A first-party-looking name whose CNAME chain lands on an ad, tracker or proxy-SDK service (hides third-party traffic behind the vendor's domain)          | T2 + host lists                    | The CNAME chain in `answers` starts in a family learned for the device and ends in a family that matches an indicator of type `ad`, `tracker` (new indicator type) or `proxy-sdk`. Once per (device, final family) per 24 h. No list loaded means no alert (D-70)                                                                                                                            | medium   | Depends on the host's lists                                                                                      | 1.1     |
| `ja4-churn`                | Randomized ClientHellos (uTLS-style) used to slip past JA4 allowlists and `new-client-fingerprint`                                                        | T3                                 | ≥ 4 distinct JA4 strings to the same (`dstIp`, `sni`) from one device in one window, when the learned maximum distinct JA4 per window for that device is ≤ 1. Skipped for classes whose `allowsBrowserJa4` is true (D-71)                                                                                                                                                                    | high     | Low on single-stack IoT                                                                                          | 1.1     |
| `lan-first-seen-domain`    | A registrable family that no device on this network has contacted in 30 days (network-scope newly observed domain)                                        | T2                                 | Two engine-wide rotating Bloom filters (G0), 15 days each, of families seen by any device. A miss in both is a hit. Severity `low`; exists as evidence for G1 and G12, never to page alone. At most 20 per device per UTC day (D-72)                                                                                                                                                         | low      | High alone; that is why it is `low` and capped                                                                   | 1.1     |
| `dormant-reactivation`     | A device that was silent for days wakes up and immediately contacts something new (sleeper implant, re-flashed device, swapped hardware)                  | T0/T1                              | A device with ≥ 3 learned active days and no events for ≥ 7 days sends again, and within its first 60 minutes back contacts a family not in its baseline (D-73)                                                                                                                                                                                                                              | high     | Medium: seasonal devices that update firmware on wake. A G3 `firmware-update` annotation removes it from scoring | 1.1     |
| `firmware-size-divergence` | One device in a fleet downloads an "update" of a different size than its peers from the same source (tampered or targeted image)                          | T1 + peer group                    | For inbound downloads ≥ 1 MB from the same source family within 72 h on ≥ 3 peers, take the mode of sizes rounded to 64 KB. Fire on a peer whose size differs from the mode by > 10 % and > 256 KB. No group means no alert (D-74)                                                                                                                                                           | high     | Low once peer groups are right (G10 helps)                                                                       | 1.1     |
| `stun-turn-relay`          | Bulk upload relayed through STUN/TURN (WebRTC relay used as a covert exfil or remote-control path)                                                        | T1                                 | TCP/UDP to 3478 or 5349, or a `dstName` with a leftmost label `stun` or `turn`, to a host not in the baseline, with ≥ 5 MB `bytesOut` in one hour (D-75)                                                                                                                                                                                                                                     | medium   | Medium: video doorbells use WebRTC. The baseline absorbs their relays                                            | 1.1     |
| `port-knock`               | A port-knocking sequence that opens a hidden backdoor listener                                                                                            | T1                                 | From one public source: ≥ 3 inbound attempts to distinct ports that end `rejected` or `no-response` within 10 s, followed within 30 s by an `established` inbound session on a different port from the same source. Cap 256 sources per device, LRU (D-76)                                                                                                                                   | high     | Low                                                                                                              | 1.1     |
| `bacnet-bbmd-write`        | A LAN client rewrites the BACnet Broadcast Distribution Table or registers as a foreign device, extending the BACnet network to an attacker               | T5                                 | `op` `Write-Broadcast-Distribution-Table` or `Register-Foreign-Device` from a client not in the learned set for that device. `ot-wan-exposure` still covers the public-address case (D-77)                                                                                                                                                                                                   | critical | Very low                                                                                                         | 1.1     |
| `modbus-unit-sweep`        | Enumeration of the serial devices behind a Modbus gateway by cycling unit identifiers                                                                     | T5 (`app.unitId`)                  | One client sends requests to ≥ 16 distinct `unitId` values on one server in one window, when the learned maximum for that pair is ≤ 2 (D-78)                                                                                                                                                                                                                                                 | high     | Low                                                                                                              | 1.1     |
| `mqtt-retained-command`    | A retained MQTT publish to a command topic, which replays to every device that reconnects (persistent takeover)                                           | T5 (`app.flags`)                   | `op` `PUBLISH`, `flags` includes `retain`, the topic has a segment `cmd`, `command`, `set`, `ota`, `config` or `firmware`, and the client (`peerIp`) was never learned publishing to that topic prefix (D-79)                                                                                                                                                                                | high     | Low. Legitimate retained command topics are learned                                                              | 1.1     |
| `rtsp-new-viewer`          | A new client pulls a camera's stream (someone is watching), the inbound mirror of `stream-to-new-destination`                                             | T5 or T1                           | Inbound RTSP `DESCRIBE`/`SETUP`/`PLAY`, or an `established` inbound flow to 554 or 8554, on a device from a client never learned. Once per (device, client) per 24 h (D-80)                                                                                                                                                                                                                  | high     | Low. NVRs and hubs are learned                                                                                   | 1.1     |
| `suppression-abuse`        | Someone with access to the host's API silences hubvik: mass `allow`/`suppress`, long suppressions of hard rules, or annotations covering most devices     | Engine (G9)                        | Needs `audit: true`. Per operator id in one hour: ≥ 20 `allow` or `suppress` calls; or any `suppress` of a hard-rule detector (clamped to 24 h by F4); or an `annotate` covering ≥ 50 % of devices for > 6 h. Reported against device id `__engine__` (D-81)                                                                                                                                 | medium   | Medium after a large initial tuning session; that is why it is `medium`                                          | 1.1     |
| `multivariate-outlier`     | A device window that is unusual in combination although no single feature crosses its own threshold                                                       | T0–T2 + G5                         | See G5. Fires when the window score is below the model's learned 0.1 percentile for 3 consecutive windows. Data carries the top 3 contributing features (D-82)                                                                                                                                                                                                                               | medium   | Medium. Shadow until evidence says otherwise                                                                     | 1.1     |
| `sequence-surprise`        | A device doing familiar things in an unfamiliar order (new command sequence, staged attack)                                                               | T0–T3 + G6                         | See G6. Fires when mean surprise per window exceeds the learned 99.9 percentile for 3 consecutive windows with ≥ 20 transitions each (D-83)                                                                                                                                                                                                                                                  | medium   | Medium                                                                                                           | 1.1     |
| `flow-shape-change`        | The first-packet shape to a known destination changes (different client stack, tunnel inside the usual port), visible even when ECH hides SNI             | T1 (`flow.splt`) + G11             | See G11. Jensen–Shannon divergence between the learned and the last 20 flows' histograms > 0.4, with ≥ 20 flows (D-84)                                                                                                                                                                                                                                                                       | high     | Medium after firmware updates. Inactive until a host supplies `splt`                                             | 1.1     |

**ATT&CK for B22** (added to `src/data/attack-map.json` in the row's commit): `dhcp-route-injection` T1557, `wpad-hijack` T1557, `ra-flood` T1498, `karma-responder` T1557, `dictionary-dga` T1568.002, `cname-cloak` T1090, `ja4-churn` T1027, `lan-first-seen-domain` T1071, `dormant-reactivation` T1195, `firmware-size-divergence` T1195.002, `stun-turn-relay` T1090, `port-knock` T1205.001, `bacnet-bbmd-write` T0836 (ICS), `modbus-unit-sweep` T0846 (ICS), `mqtt-retained-command` T0855 (ICS), `rtsp-new-viewer` T1125, `suppression-abuse` T1562.001. The three model rows carry no technique id.

**New data and indicator types.** `src/data/words.json`: 2,000 common English words of 3–12 letters, one array, at most 16 KB, counted toward the 200 KB `src/data` cap. Its source and license are Q-23. New indicator type `tracker` (domain match), loaded through `loadIndicators`. The core ships no tracker list.

**Hard rules.** None of these rows is a hard rule while in shadow. A promotion decision may propose hard-rule status for `bacnet-bbmd-write` and `port-knock`; that is a separate D-n.

## B23. Shadow detectors (new rows for 1.2, spec 3.4)

**Gate.** No row in this section may be built before C10 row 0.6 is ticked (0.9.1). Every row ships `meta.mode: 'shadow'` and follows the 0.5 shadow rule. Each row is a behavior no current row reports, and each one is visible from an event the engine already accepts. None of them blocks traffic. Each costs at most 2 KB per device on the 7-day `shadow: true` sweep (D-91 `[PROPOSED]`).

| Detector               | Behavior                                                                                                                                                               | Input                            | Rule                                                                                                                                                                                                                                                                           | Severity | Risk                                                                | Release |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------- | ------------------------------------------------------------------- | ------- |
| `graph-contagion`      | A stage spreads across LAN neighbors. Distinct from `fleet-wave` (one new destination, many devices) and from `campaign` (one story on the devices that already fired) | T1 + F7 graph                    | Shadow. H2 intensity on the device's LAN neighbors' anomaly times for the same stage. `mu = 0.02`, `alpha = 0.8`, half-life 10 min, ring 32, fires at intensity ≥ 3 with at least 2 neighbor events in the ring (D-90 `[PROPOSED]`). Cap 8 stages per device                   | high     | Medium when the graph is dense. No graph means no alert             | 1.2     |
| `doh-bypass`           | DNS over HTTPS to a public resolver the device never learned. `resolver-bypass` reads ports 53 and 853 only                                                            | T3 (`tls.sni` or `flow.dstName`) | Shadow. While watching, port 443 and a name equal to, or a subdomain of, one suffix in the H3 list, and that suffix was not learned. Once per suffix per 24 h. No list loaded means no alert (Q-26)                                                                            | high     | Low once the device's own DoH resolver is in the baseline           | 1.2     |
| `spectral-beacon`      | A low-amplitude period that `new-beacon` (MAD) and `jitter-beacon` (histogram) both miss                                                                               | T1                               | Shadow. Per non-baseline `dstIp`, 64 inter-arrival lags, cap 32 destinations, LRU. Fire when one lag in 30 s–6 h holds ≥ 0.35 of the normalized autocorrelation, with ≥ 24 gaps, and neither beacon detector fired for that destination in the same window (D-92 `[PROPOSED]`) | high     | Medium: NTP and push keepalives. Baseline destinations are excluded | 1.2     |
| `modbus-address-sweep` | A client walks register or object addresses behind one unit. Distinct from `modbus-unit-sweep`, which walks unit ids                                                   | T5 (`app.target`)                | Shadow. One client, one server, one window, ≥ 24 distinct `target` values, learned maximum for that pair ≤ 4 (D-93 `[PROPOSED]`)                                                                                                                                               | high     | Low                                                                 | 1.2     |
| `mqtt-will-takeover`   | A CONNECT whose will publishes a command to a topic the client was never learned on. The will runs when the session drops                                              | T5                               | Shadow. `op` `CONNECT`, `flags` includes `will`, topic segment `cmd`, `command`, `set`, `ota`, `config` or `firmware`, client not in the learned publisher set for that topic prefix. Cap 64 clients (D-94 `[PROPOSED]`)                                                       | high     | Low. Legitimate will topics are learned                             | 1.2     |

**ATT&CK for B23** (added in the row's commit, not before): `graph-contagion` T1021, `doh-bypass` T1071.004, `spectral-beacon` T1071, `modbus-address-sweep` T0846 (ICS), `mqtt-will-takeover` T0855 (ICS).

**H3 name list, not a feed.** The DoH suffixes are a fixed list of resolver names: `dns.google`, `dns.cloudflare.com`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`. Q-26 picks the list. The row waits for that answer. The list is at most 1 KB inside `src/data/`.

**Hard rules.** None of these rows is a hard rule while in shadow.

D-92, D-93 and D-94 exist only for the rows above. They stay `[PROPOSED]` and they are not implemented while 0.6 is open.

## B24. Shadow detectors (new rows for 1.6, spec 3.7)

**Gate.** C10 row 0.6 is still open. Every row ships `meta.mode: 'shadow'` and follows the 0.5 shadow rule. Each row is a behavior no current row reports, and each one is visible from an event the engine already accepts. None of them blocks traffic. Each costs at most 2 KB per device on the 7-day `shadow: true` sweep. D-102 to D-105 are `[PROPOSED]`.

| Detector           | Behavior                                                                                                                                                        | Input           | Rule                                                                                                                                                                                                                                                                                                                                    | Severity | Risk                                                                                         | Release |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | -------------------------------------------------------------------------------------------- | ------- |
| `dispersed-flood`  | One device sends a one-way burst to many public destinations. Each destination stays under `egress-flood`, so a per-destination flood rule stays quiet          | T1              | Shadow. One window. A destination counts when `bytesIn / bytesOut` is under 0.05, packets are at least 200 and under 50,000, and bytes out are under 200,000,000. Fire at 8 or more such destinations when the window total is at least 8,000 packets or 8,000,000 bytes (D-102 `[PROPOSED]`). The destination cap is `maxDestinations` | high     | Low. Two-way camera uploads do not count. A single hot destination stays with `egress-flood` | 1.6     |
| `txt-channel`      | DNS TXT or NULL queries used as a channel. The leftmost label is 20 to 40 characters, so `dns-tunnel` does not score it as a long label                         | T2              | Shadow. Same qname, 12 or more TXT or NULL queries in one window, name not learned. A label shorter than 20 or longer than 40 is ignored. Cap 64 names in the window and 64 learned names (D-103 `[PROPOSED]`)                                                                                                                          | high     | Low. One TXT lookup does not fire                                                            | 1.6     |
| `inbound-lateral`  | After a public inbound session is established, the device talks to LAN peers it never learned                                                                   | T1              | Shadow. Ring of 8 inbound public `established` sessions. Fire when 3 or more new unicast LAN peers appear with the newest of those sessions still inside 300,000 ms. A peer at exactly 300,000 ms counts. A peer at 300,001 ms does not. Learned peers and group addresses do not count (D-104 `[PROPOSED]`)                            | high     | Low. Hubs that already talk on the LAN are learned                                           | 1.6     |
| `short-lived-cert` | A TLS certificate whose lifetime is at most 48 hours, on a name the device did not learn. `cert-change` only sees a certificate that replaced one already known | T3 (`tls.cert`) | Shadow. `notAfter - notBefore` is greater than 0 and at most 172,800,000 ms. Once per certificate per 24 h. The same certificate fires again at exactly 86,400,000 ms and stays silent at 86,399,999 ms. Cap 64 learned names and 64 seen certificates (D-105 `[PROPOSED]`). Needs `notBefore` (D-106 `[PROPOSED]`)                     | medium   | Medium. A device that renews a one-day certificate is learned                                | 1.6     |

**ATT&CK for B24** (in `src/data/attack-map.json`): `dispersed-flood` T1498, `txt-channel` T1071.004, `inbound-lateral` T1021, `short-lived-cert` T1588.004.

**Hard rules.** None of these rows is a hard rule. They do not fire during learning.

## B25. Shadow detectors (new rows for 2.0, spec 3.8)

**Gate.** C10 row 0.6 is still open. Every row ships `meta.mode: 'shadow'` and follows the 0.5 shadow rule. Each row is a behavior no current row reports, and each one is visible from an event the engine already accepts. None of them blocks traffic. Each costs at most 2 KB per device on the 7-day `shadow: true` sweep. D-107 to D-110 are `[PROPOSED]`. The 2026 reports behind the rows are in Appendix B. The numbers below are starting values, not measurements from those reports.

| Detector      | Behavior                                                                                                                                                   | Input | Rule                                                                                                                                                                                                                                                                                          | Severity | Risk                                                                        | Release |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | --------------------------------------------------------------------------- | ------- |
| `h2-fanout`   | One device opens HTTP/2 to many new public destinations in one window. `browser-mimic` needs a host JA4 list and fires on a single handshake               | T3    | Shadow. TLS `alpn` includes `h2`. A public destination counts when it was not learned. Fire at 64 destinations. 63 stays silent. Cap `maxDestinations`. Once per window (D-107 `[PROPOSED]`)                                                                                                  | high     | Medium. A device that opens many new HTTP/2 destinations in one window      | 2.0     |
| `onion-name`  | A DNS name, SNI, or flow name ends in `.onion`. `tor-or-proxy` stays quiet unless an indicator feed is loaded                                              | T2    | Shadow. Fire on a name that ends in `.onion` and was not learned. Once per name per 24 h. The same name fires again at exactly 86,400,000 ms and stays silent at 86,399,999 ms. Cap 64 learned names and 64 seen names (D-108 `[PROPOSED]`). SNI and `dstName` count when those events arrive | high     | Low. An IoT device does not look up a Tor hidden service                    | 2.0     |
| `proxy-fanin` | Many new public clients hold established two-way sessions to the device. `p2p-pattern` wants 30 peers. `inbound-from-wan` fires on one unsolicited session | T1    | Shadow. TCP `established`, both byte counts above 0, `dstPort` above 1024, public source. Fire at 8 sources that were not learned. 7 stays silent. Port 1024 stays silent. A scan or a one-way flow does not count. Cap `maxDestinations`. Once per window (D-109 `[PROPOSED]`)               | high     | Low. A learned inbound peer does not count, and a scan has no two-way bytes | 2.0     |
| `scatter-udp` | A one-way UDP burst spread so widely that each destination stays under `dispersed-flood`. DNS and NTP do not count                                         | T1    | Shadow. Public outbound UDP, not port 53 or 123. A destination counts at 20 to 199 packets with `bytesIn / bytesOut` under 0.05. 200 packets on one destination stays with `dispersed-flood`. Fire at 40 destinations and at least 800 packets in the window (D-110 `[PROPOSED]`)             | high     | Low. DNS, NTP, and a destination at 200 packets stay with the other rows    | 2.0     |

**ATT&CK for B25** (in `src/data/attack-map.json`): `h2-fanout` T1498, `onion-name` T1090.003, `proxy-fanin` T1090, `scatter-udp` T1498.

**Hard rules.** None of these rows is a hard rule. They do not fire during learning.

---

# PART C — SCORING, OPERATIONS, EVALUATION

## C1. Correlation into incidents

Single anomalies are noisy. Operators act on incidents.

- An **incident** groups anomalies on one device within `incidentWindowMs` (default 30 min, sliding).
- Each anomaly maps to a stage: **recon** (scans, sweeps) → **c2** (new-beacon, dga, direct-ip, threat-intel, tor) → **spread** (horizontal-scan, lan-lateral, brute-force-out) → **impact** (floods, reflection, slow-exfil, dns-tunnel).
- **Risk score** 0–100 = sum of `severityWeight × confidence`, ×1.5 for each additional distinct stage, with exponential decay (half-life 6 h). `ack()` halves the remaining score.
- Incident severity: ≥ 2 stages or score ≥ 70 → `critical`.
- **Dedup groups (0.5).** Anomalies with the same `dedupGroup` on the same device inside one window count once in the score: the highest `severityWeight × confidence` among them. All of their ids stay in `anomalyIds`.
- Emitted `incident` payload: `{ id, device, stages, score, severity, anomalyIds, firstTs, lastTs, summary }` where `summary` is a one-line plain-English story, e.g. _"cam-1 contacted a never-seen domain at 03:00, then scanned 400 hosts on port 23, then sent 80 MB to that domain."_

The 0.0.1 demo is exactly a 3-stage incident. Today it prints 6 separate lines.

**3.3.** With `scoring: 'lr'` (G1) the score above is replaced by a posterior; the additive score stays the default and is still reported. With `alerts: true` (G2) an incident pages through the `alert` event, not through `incident`. The order of evaluation is fixed in G14.

## C2. MITRE ATT&CK mapping

Every anomaly carries `attack` IDs where a clear mapping exists. Examples: `T1046` network service discovery (scans), `T1110` brute force, `T1071.004` DNS application protocol, `T1568.002` DGA, `T1572` protocol tunneling, `T1041` exfiltration over C2, `T1498` network DoS, `T1557.002` ARP cache poisoning, `T1090.003` multi-hop proxy (Tor). Mappings live in one table so they can be corrected without touching detectors.

## C3. Output formats

Core emits native objects. Optional packages convert:

`@hubvik/export-ocsf` (OCSF Detection Finding), `-syslog` (RFC 5424 / CEF), `-webhook`, and later `-ecs` (Elastic) and `-mqtt` (for home-automation hubs). `-ecs` exists at 0.1.0 and `-mqtt` exists at 0.1.1. Both are UNVERIFIED.

**OCSF version is an option, not a constant.** Consumers pin versions: Cisco XDR's findings intake accepts OCSF 1.4.0 Detection Findings, and AWS Security Hub uses OCSF 1.6. `export-ocsf` takes `{ ocsfVersion: '1.4.0' }` (default `'1.4.0'`) and writes it into `metadata.version`. Fixed mapping:

| hubvik                   | OCSF                                                                          |
| ------------------------ | ----------------------------------------------------------------------------- |
| anomaly                  | `class_uid` 2004 Detection Finding, `activity_id` 1 Create, `type_uid` 200401 |
| incident escalated       | same class, `activity_id` 2 Update, `type_uid` 200402                         |
| `severity` info…critical | `severity_id` 1…5                                                             |
| `fingerprint`            | `finding_info.uid`                                                            |
| `attack[]`               | `finding_info.attacks[]` with technique uid                                   |
| `evidence.sample`        | `evidences[]` (omitted when `evidence: false`)                                |

A test validates one anomaly and one incident against a vendored JSON copy of the 1.4.0 Detection Finding required fields, stored under `packages/export-ocsf/test/fixtures/` (test-only, not packed).

## C4. Resource limits

| Limit                          | Default                                                     |
| ------------------------------ | ----------------------------------------------------------- |
| Devices                        | 10 000                                                      |
| Destinations per device        | 5 000                                                       |
| Alert-dedup entries per device | 5 000 (LRU)                                                 |
| History windows                | 10 080                                                      |
| Indicators                     | 1 000 000, stored as sorted arrays / CIDR tree, not objects |
| Per-window dst set             | Stops growing after fan-out fires; count only               |

Budgets: **< 100 KB per watching device with all 0.x detectors on; < 30 µs median `feed()` on a Raspberry Pi 4.** Measured by `bench/` in the repo every release.

The unpacked core package cap is 900 KB, raised from 750 KB on 2026-10-22. The measured unpacked size on that day was 824522 bytes. OpenWrt-class hosts that run Node have far more flash, and Node itself is > 30 MB. No packed file may exceed 60 KB. `src/data/` must total at most 200 KB. `src/engine/engine.js` is no longer exempt (D-35).

From 3.1 the memory budget is measured on the 200-device, 7-day rich-traffic line (heap + ArrayBuffers), not only the 2-event line. The default line includes every Part F option that defaults on. Shadow detectors, the horizon ring, and the LAN graph are off on that line (D-34). A second line with `shadow: true` uses the same CI gate, 120 KB per device, which is 20% above the 100 KB requirement. Its median is recorded and is not a gate. Part F caps: 4 canaries per engine, 1,000 explanations, 256 campaigns × 64 edges, 32 LAN edges and 64 WAN families per device in the graph, 16 addresses per MAC and 50,000 identity rows, 256 rules × 10,000 groups, 10,000 feedback records, 1,000 federated summaries.

3.3 caps (engine-wide, reported on their own BENCHMARKS line): 256 annotations for `'*'` plus 64 per device, 10,000 audit records, 64 templates × 1,000 partial matches, 16 outlier models of about 41 KB each, 2 Bloom filters of 64 KB each, 72 sequence tokens. Per device: 160 B drift state, 256 B MinHash, 768 B sequence counts, 512 B flow-shape histograms, 64 B outlier feature accumulator.

## C5. Feedback loop

- `ack` / `suppress` / `allow` calls are recorded with operator ID if supplied.
- `stats().precision` estimates per-detector false-positive rate from suppress/allow vs ack. A detector whose estimated FP rate passes 50 % over 7 days emits `warning` `NOISY_DETECTOR`.

## C6. Evaluation (binding from 0.5)

Unit tests and simulated benign runs prove the code runs. They do not prove detection works. This section says how to get numbers that can go in a README.

### C6.1 Datasets: what each one can and cannot do

| Dataset                                                    | Raw form usable by the engine                                     | Use it for                                                                               | Do not use it for                              |
| ---------------------------------------------------------- | ----------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ---------------------------------------------- |
| **CICIoT2023** (UNB CIC; 33 attacks, 105 devices)          | PCAP published → Zeek → `adapter-zeek`                            | T1/T2/T3 detectors: scans, floods, brute force, Mirai, spoofing                          | Proxyware, OT                                  |
| **IoT-23** (Stratosphere Lab)                              | PCAP and Zeek `conn.log` published → `adapter-zeek`               | Real malware C2 and propagation; long benign captures                                    | OT, TLS fingerprint detectors (no JA4 in logs) |
| **IoT network intrusion dataset** (IEEE DataPort, 42 PCAP) | PCAP including ARP-spoofing, SYN flood, scans, Mirai brute force  | `arp-spoof` and other T4 checks, after the host-side ARP/DHCP extraction is scripted     | Long-run FP estimates (captures are short)     |
| **CICIoMT2024** (UNB CIC)                                  | PCAP for Wi-Fi/MQTT traffic                                       | MQTT detectors (`mqtt-*`), floods against brokers                                        | Non-MQTT devices                               |
| **CIC IoT-DIAD 2024**                                      | Published as extracted features. Raw PCAP availability unverified | Nothing until the human confirms raw PCAP is downloadable                                | —                                              |
| **N-BaIoT**                                                | 115 pre-computed statistics per record. No flows, no PCAP         | **Nothing.** The engine consumes events, not feature vectors. Removed from the plan (D9) | Any engine metric                              |

No public dataset found covers BADBOX/Kimwolf-style proxyware or BACnet/Modbus writes against a building. Those detectors stay on **synthetic replay only**, and every place they are described says so.

### C6.2 Protocol

- [x] Per device, sort events by `ts`. Learn on the benign prefix, at least 24 h when the capture has it; otherwise record the actual learning span next to every result.
- [x] `lock()`, then replay the rest including attacks, with all tiers the source provides.
- [x] **Detection** = at least one anomaly at `medium` or above on the attacking device inside the labeled attack interval plus 5 minutes. **Time to detect** = first such anomaly minus attack start.
- [x] **False positives** = anomalies at `medium` or above on benign intervals, divided by benign device-days.
- [x] **3.3: two levels.** Every result file reports false positives at the anomaly level (above) and, when `alerts: true`, at the alert level (G2), each with its Wilson interval. C6.3 is judged at the anomaly level until a person decides otherwise (Q-20).
- [x] Report every rate with its count and a 95 % Wilson interval. A rate from fewer than 20 attack instances is printed as "n too small", not as a percentage.
- [x] **Ablation.** For each detector, recompute detection with it disabled. A detector with zero unique detections and a false-positive rate above its C6.3 gate gets a spec change proposal: default `enabled: false` or severity `info`. The harness writes the proposal; the human decides.
  - [ ] The human has decided a proposal
- [x] **Evasion suite** (synthetic, in `eval/evasion/`): slow scan at 1 host per window, beacon with 40 % jitter, exfil at 0.9 × the `slow-exfil` limit, flood split across 10 destinations. The results are published as **known blind spots**. Do not tune thresholds against this suite.

Short lab captures make FP-per-day estimates weak. They support the 0.6 gate. They do not replace the 30-day pilot for 1.0.

### C6.3 Gates

| Severity | Max false positives     | Met |
| -------- | ----------------------- | --- |
| ≥ high   | < 1 per device per week | [ ] |
| medium   | < 1 per device per day  | [ ] |

- [x] `eval/run.mjs --dataset <name> --zeek-logs <dir>` writes `eval/results/<dataset>.json` and `.md`.
- [x] README numbers are copied from those files only.
- [x] **Publish the misses** next to the hits.

## C7. Security of the package itself

- Zero runtime dependencies in core. Adapters and exporters pin exact versions.
- `npm publish --provenance` from CI; 2FA on the npm account.
- `SECURITY.md` with a disclosure address and response time.
- Fuzz `feed()` and `importBaseline()` with random input (built-in `node:test` + a seeded generator).
- First npm publish is manual with 2FA; later releases use npm trusted publishing (OIDC) from GitHub Actions. No long-lived npm tokens anywhere.
- **Regulation.** If you sell hubvik, or a gateway containing it, into the EU, it is a product with digital elements under the Cyber Resilience Act. Article 14 reporting has applied since **11 September 2026**: actively exploited vulnerabilities and severe incidents go through ENISA's Single Reporting Platform, which went live that day and routes one submission to the coordinating CSIRT and ENISA. It is staged: early warning within 24 h, then notification, then a final report. At launch the platform takes web forms, not an API, so plan a human step. Reporting also covers products already on the EU market. Most other CRA obligations apply from **11 December 2027**. Whether a free open-source library falls under manufacturer or steward rules is a legal question; ask a lawyer before the first EU sale.

## C8. Package layout

```
hubvik/                 (core, npm tarball)
  src/index.js  src/index.d.ts
  src/engine/   src/detectors/<id>.js   src/data/psl.json  src/data/attack-map.json
  enforce/  learn/  owner/   (copied from the root folders when packed)
  README.md LICENSE CHANGELOG.md SECURITY.md
repo only (not published): test/ eval/ bench/ examples/ fuzz/
separate packages: @hubvik/adapter-*, @hubvik/export-*
```

`package.json`: `exports` with `types` + `require`; `files` whitelist; `repository`, `bugs`, `homepage`; `engines.node >= 22`; `sideEffects: false`. Check with `npm pack --dry-run` before each publish. The unpacked core cap in `scripts/pack-check.mjs` is 1440 * 1024 bytes. D-86 recorded 900 KB. D-111 records the 956 KiB cap and the 3.1.0 changelog figure of 971688 bytes unpacked. D-152 records the 1024 KiB cap. D-163 records the 1088 KiB cap. D-169 records the 1120 KiB cap. D-186 records the 1440 KiB cap. The 3.4.0 pack measured 1014694 bytes unpacked. The 3.5.0 pack measured 1035842 bytes unpacked. The 4.0.0 pack measured 1048565 bytes unpacked. The 4.1.0 pack measured 1065119 bytes unpacked. The 4.2.0 pack measured 1080770 bytes unpacked. The 4.3.0 pack measured 1093500 bytes unpacked. The 4.4.0 pack measured 1100510 bytes unpacked. The 4.5.0 pack measured 1131978 bytes unpacked. The 5.0.0 pack measured 1416140 bytes unpacked. The measured unpacked size on 2026-10-22 was 824522 bytes. OpenWrt-class hosts that run Node have far more flash, and Node itself is > 30 MB. No packed file may exceed 60 KB. `src/data/` must total at most 200 KB. `src/engine/engine.js` is no longer exempt (D-35).

## C9. Versioning

Semver. While 0.x, minor may break API. Changing any threshold formula or default is a minor bump because it changes which alerts fire. Baseline format change bumps baseline `version`.

## C10. Roadmap

Rows 0.1–0.4 are history. Their gate column records what was planned; the **Met?** column records what happened.

| Release   | Scope                                                                                                                                                                                                                                                                                                           | Gate                                                                                                                                                                                                                    | Met?                                                                                                                                                   |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **0.1**   | Engine fixes, original 4 detectors, plugin interface                                                                                                                                                                                                                                                            | All v1 acceptance tests                                                                                                                                                                                                 | [X]                                                                                                                                                    |
| **0.2**   | T1/T2, hard rules, 0.2 detectors, conntrack + dnsmasq adapters                                                                                                                                                                                                                                                  | CICIoT2023 Recon/DDoS/Mirai ≥ 90 %, FP gates                                                                                                                                                                            | [ ] not run                                                                                                                                            |
| **0.3**   | 0.3 detectors, T4, incidents, proxyware, class priors                                                                                                                                                                                                                                                           | IoT-23 results published; BADBOX/Kimwolf replay                                                                                                                                                                         | [ ] replay only                                                                                                                                        |
| **0.4**   | T3, T5, OT, MQTT/ONVIF, fleet, Zeek/Suricata adapters, exporters                                                                                                                                                                                                                                                | 30-day pilot, home + building                                                                                                                                                                                           | [ ]                                                                                                                                                    |
| **0.5**   | Part E WP-0 to WP-8: defects D1–D12, learning quality, evidence/dedup, checkpoint, `identity-change`, B20 rows, fuzz, bench                                                                                                                                                                                     | `npm run gate` with the all-tier benign matrix; fuzz 100,000 inputs clean; bench budgets met; `spec-coverage` clean                                                                                                     | [X] x86 proxy. [ ] Raspberry Pi 4. [ ] real-traffic evaluation                                                                                         |
| **0.6**   | WP-9, WP-10: eval harness, OCSF version option. Detector dispositions from ablation                                                                                                                                                                                                                             | CICIoT2023 and IoT-23 results files exist and are in the README, misses included; C6.3 FP gates met for every default-on detector                                                                                       | [ ]                                                                                                                                                    |
| **0.7**   | Part E WP-11 to WP-18: memory budget, shadow mode and canaries, streaming statistics, metamorphic suite, explainability, identity, feedback and labels, learning-poisoning guards                                                                                                                               | 7-day 200-device retained memory < 100 KB per device; metamorphic suite green; fuzz clean including new import paths; `test/diff/` within D-17                                                                          | [X] 68.69 KB/device, check 213/213, fuzz clean, test/diff within D-17. [ ] real traffic                                                                |
| **0.8**   | WP-19 to WP-22: long-horizon aggregates, graph, campaigns, every B21 row in shadow, rule language                                                                                                                                                                                                               | Every B21 row: holdout or replay result, standard four tests, zero `shadow-anomaly` ≥ medium on the all-tier benign matrix. No B21 row is live                                                                          | [X] defaults 67.86 KB/device, shadow:true 74.39 KB/device, 1,000-device median 6.92 µs, check 290/290, fuzz clean. [ ] real traffic                    |
| **0.9**   | WP-23 to WP-26: load shedding, incremental checkpoints, calibrated confidence, class suggestion, time zones, redaction, sharding, federation, new adapters, exporters, response hints, CLI. 3.2 adds WP-28 to WP-37 (0.6.4)                                                                                     | 0.8 gate; WP-28 gate green on the 0.9 tree; F15 met (WP-32); `shadow: true` median < 10 µs (WP-34); Raspberry Pi 4 bench measured by the human; every package passes `npm run gate`                                     | [X] `ac4d8d3` gate and demo exited 0 (check 355/355, coverage 97.08% lines / 84.67% branches). [ ] `shadow: true` median as a gate. [ ] Raspberry Pi 4 |
| **0.10**  | WP-39 to WP-46 (spec 3.3 groups A and B): threshold sweep, adaptive adversary, annotations, likelihood-ratio fusion, the `alert` event, drift monitor, audit log, asset criticality, attack-chain templates, peer-group suggestion. No new detector row                                                         | WP-28 green; `eval/results/fp-reduction.md` with IoT-23 anomaly- and alert-level FP rates before and after; `test/diff/` byte-identical with every 3.3 option off; 0.8.2 memory and CPU budgets met                     | [ ]                                                                                                                                                    |
| **1.0**   | MUD input, API freeze, security review, B21 promotions decided from eval and pilot labels                                                                                                                                                                                                                       | 0.6 gate met; 30-day pilot on ≥ 1 home and ≥ 1 building with FP per device-day published; one minor release with no API change                                                                                          | [ ]                                                                                                                                                    |
| **1.x**   | `day-of-week-drift`, `sni-ip-mismatch`, `discovery-spoof`, `fleet-baseline-poisoning`, `mac-randomization-churn`, `ot-schedule-drift`, `reverse-shell-shape`, `llmnr-nbns-poison`, `dns-answer-mismatch`. Numeric defaults are now in Part B                                                                    | Shipped as Rel 0.9 shadow. Each still needs a benign all-tier run + an eval or replay result before going live                                                                                                          | [ ]                                                                                                                                                    |
| **1.1**   | WP-47 to WP-51 (spec 3.3 group C): Bloom filter, half-space trees, sequence model, flow-shape fingerprints, every B22 row in shadow                                                                                                                                                                             | C10 row 0.6 ticked. Every B22 row: holdout or replay result, standard four tests, zero `shadow-anomaly` ≥ medium on the all-tier benign matrix, ≤ 2 KB per device on the 7-day `shadow: true` sweep. No B22 row is live | [ ]                                                                                                                                                    |
| **1.2**   | WP-52 and WP-53 (spec 3.4 group A): alpha-investing alerts, Hawkes primitive. B23 rows only after this row's gate and after C10 row 0.6                                                                                                                                                                         | `fdr` default off; `test/diff/` byte-identical with `fdr` off; H1 and H2 tests in Part H; D-112 and D-87 to D-94 approved; no B23 file until C10 row 0.6 is ticked                                                      | [ ]                                                                                                                                                    |
| **1.4**   | `correlate` (0.10): join a DNS or TLS name onto a later flow by sensor id. Zeek 0.2.0 and Suricata EVE 0.2.0 emit `uid`, `tcpOutcome`, direction, and device `bytesOut`. No new detector row                                                                                                                    | `correlate` default off; cap 4,096; 120 s; Zeek conn drives `port-knock`; joined logs drive `cloud-storage-exfil` only when the option is on                                                                            | [x] npm `hubvik@1.4.0`                                                                                                                                 |
| **1.5**   | Conntrack 0.3.0 (0.11): TCP state, reply counters, and a private-address direction when the caller does not pass one. No new detector row                                                                                                                                                                       | Inbound `SYN_SENT` is `no-response`; an established line keeps original `bytesOut` and adds reply `bytesIn`; three silent inbound ports and one established session fire shadow `port-knock`                            | [ ]                                                                                                                                                    |
| **1.6**   | B24 (0.12): `dispersed-flood`, `txt-channel`, `inbound-lateral`, `short-lived-cert`. All shadow. `tls.cert.notBefore` is kept when it is a finite number. No change to the live anomaly stream while `shadow` is false                                                                                          | Each row fires on its attack, is silent one step outside its threshold, is silent on one 14-day benign pass per simulated class, and rejects an over-cap import. D-102 to D-106 approved                                | [ ]                                                                                                                                                    |
| **2.0.1** | B25 (0.13): `h2-fanout`, `onion-name`, `proxy-fanin`, `scatter-udp`. All shadow. The call surface is unchanged from 1.6.0                                                                                                                                                                                       | Each row fires on its attack, is silent one step outside its threshold, is silent on one 14-day benign pass per simulated class, and rejects an over-cap import. D-107 to D-110 approved                                | [ ]                                                                                                                                                    |
| **3.3.0** | Planned, not built. WP-61 to WP-65 (J1–J5): detector freeze, holdout scorecard, profile `all` or `core`, on-box pilot, device bench. No new detector row                                                                                                                                                        | J1–J5 built; a scorecard committed for every existing results file; `npm run gate` green; D-85 holds                                                                                                                    | [ ]                                                                                                                                                    |
| **3.4.0** | WP-66 to WP-68 (J6–J8): detector families default off, explain on every live detector, operator advice. No new detector row                                                                                                                                                                                     | the 3.3.0 gate met; J6–J8 built; benign-matrix incident counts recorded in BENCHMARKS                                                                                                                                   | [x]                                                                                                                                                    |
| **3.5.0** | WP-69 (J9): coverage map, pipeline self-test, lock readiness score, and a host-supplied signed model pack (default off, no pack file in the package). The engine never calls `lock()`. No new detector row. One npm publish                                                                                     | the 3.4.0 gate met; J9 done-when met                                                                                                                                                                                    | [x]                                                                                                                                                    |
| **4.0.0** | `house`, `attention`, `timeline`, and `changes` are in this tree. The twenty 0.21 names stay behavior only until C10 row 0.6 is ticked. No detector file in this tag. Self-test cap stays 16                                                                                                                    | the 3.5.0 gate met; the four household reads leave the anomaly stream unchanged                                                                                                                                         | [x]                                                                                                                                                    |
| **4.1.0** | `at`, `diffBaseline`, `without`, `story`, and `drill` are in this tree. A host-supplied volume or file event can lead the story. The library does not open the file. The live engine emits nothing from `drill` or `without`                                                                                    | the 4.0.0 gate met                                                                                                                                                                                                      | [x]                                                                                                                                                    |
| **4.2.0** | `exportSketch`, `importSketches`, `fleet`, and the allow sketch are in this tree. No raw flows. The host passes `cap`. `fleet()` stays off until `{ on: true }`. Fewer than 3 peer gateways stays quiet                                                                                                         | the 4.1.0 gate met                                                                                                                                                                                                      | [x]                                                                                                                                                    |
| **4.3.0** | `doctor` names which 4.0.0 behaviors the logs on this host still leave blind, and returns the adapter set and options for that sample. The plan runs on a throwaway engine. The engine does not assign a class                                                                                                  | the 4.2.0 gate met                                                                                                                                                                                                      | [x]                                                                                                                                                    |
| **4.4.0** | `attest` writes one signed self-test document: engine version, options hash, coverage summary, fired or blind per canned scenario, and the bench lines the caller already measured. `verifyAttestation` checks the signature and the hash. No detection-rate field. The live engine emits nothing from `attest` | the 4.3.0 gate met                                                                                                                                                                                                      | [x]                                                                                                                                                    |
| **4.5.0** | The household record is in this tree. The host sets a display name and a group. `timeline` and `attention` survive restart. Acknowledgements stick. `record`, `device`, `group`, `mark`, and `sinceMark` read facts already stored. `exportRecord` signs that record. No detector file. No detection-rate field | the 4.4.0 gate met                                                                                                                                                                                                      | [x]                                                                                                                                                    |
| **4.6.0** | With `responseHints: true` the `horizontal-scan` hint is `isolate-device`. The source of `@hubvik/enforce`, `@hubvik/learn`, and `@hubvik/owner` 0.1.0 is in the tag (0.23). Core still only reports. No detector file                                                                                          | the 4.5.0 gate met                                                                                                                                                                                                      | [x]                                                                                                                                                    |
| **5.0.0** | One npm package. `hubvik/enforce`, `hubvik/learn`, and `hubvik/owner` are optional parts of `hubvik` (0.23, D-185). `require('hubvik')` loads none of them and still only reports. No detector file. No threshold change                                                                                        | the 4.6.0 gate met                                                                                                                                                                                                      | [x]                                                                                                                                                    |

---

# PART F — ADVANCED ENGINE CAPABILITIES (spec 3.1)

Part F is engine work, not detector rows. Each section says what it is, the API, the defaults, the caps, and what makes it done. Everything stays zero-dependency, deterministic in tests, and off by default unless a section says otherwise. A section that changes existing anomaly output must be behind an option that defaults to today's behavior, or must pass `test/diff/` within the D-17 tolerance.

## F0. Design constraints for all of Part F

- **Memory.** Each feature states its per-device bytes and adds a line to `bench/run.js`. The 7-day, 200-device figure with every Part F option on must stay under 100 KB per device (C4). A feature that cannot fit ships with its option defaulting off, and `docs/BENCHMARKS.md` records the number.
- **Determinism.** No `Date.now()`, no `Math.random()`, no wall-clock timing in any decision path. F11 (load shedding) takes an injectable clock. Hashes are seeded FNV-1a / Murmur3 finalizer from `src/engine/stats/hash.js`, never `crypto.randomBytes`, so state is reproducible.
- **Validation before mutation.** Every new import path (`loadRules`, `restore` of a delta, `importPeerSummaries`) validates the whole input before changing state, rejects `__proto__` / `constructor` / `prototype`, and has a seeded fuzz target in `fuzz/`.
- **Nothing blocks traffic.** F16 produces text a host may apply. The core never runs a command.

## F1. Shadow mode and threshold canaries

The measurement layer. Required before any B21 row (0.5 shadow rule) and before any threshold change proposed by ablation.

**Shadow detectors.**

- `meta.mode: 'live' | 'shadow'`. Default `live` for B1–B20, `shadow` for B21.
- A shadow detector that the `shadow` option selects runs exactly like a live one (learn, check, window close, export, import) but its drafts are emitted as event `shadow-anomaly` (same shape as A7/A7.1 plus `shadow: true`). They do not get an `incidentId`, do not count toward `alert-storm`, and are not passed to `post-update-drift` or `supply-chain-suspect`. With `shadow: false` (the default) it does not run, does not create state, and is omitted from `exportBaseline()`.
- `createEngine({ detectors: { id: { mode: 'live' } } })` may promote a shadow detector. The engine then emits `warning` `SHADOW_PROMOTED_BY_HOST` once per detector, so the decision is visible in logs.
- `stats().shadow[id] = { fired, devices, bySeverity, wouldJoinIncident }`. `wouldJoinIncident` counts drafts that would have joined an open incident on that device had they been live.
- A shadow draft never reaches an exporter unless the host subscribes to `shadow-anomaly`.
- `exploit-probe-http`, `young-domain`, and `ttl-anomaly` are shadow. Their own state round-trips through `exportBaseline()` and `importBaseline()` when `shadow` selects them. The differential comparison ignores a shadow id that is missing on one side (D-24), so the live detectors' baseline stays the oracle.
- Importing a baseline that contains shadow state into an engine with `shadow: false` does not throw. The bytes stay on the device and the detectors do not run. A later `exportBaseline()` omits those keys.

**Threshold canaries.**

- `createEngine({ detectors: { 'vertical-scan': { canary: { minPorts: 8 } } } })` runs a second instance of a live detector with the overrides, in shadow, on the same events.
- `stats().canary[id] = { liveOnly, canaryOnly, both }`, counted by anomaly fingerprint per window.
- Cap 4 canaries per engine. A fifth throws at `createEngine`. Canary state counts toward memory and is not exported in baselines or checkpoints.
- Use: an ablation proposal ("raise X", "disable Y") is tested as a canary on the pilot for 7 days before anyone edits a default.

**Done when:** a shadow detector never changes the anomaly stream, incident stream or `exportBaseline()` output of the live detectors (checked by `test/diff/`). Canary diff counts are deterministic across two runs. The all-tier benign matrix emits zero `shadow-anomaly` at medium or above for every B21 row that is implemented.

## F2. Streaming statistics library

`packages/core/src/engine/stats/`, one file per primitive, each fully unit-tested against an exact reference on seeded data.

| File             | Primitive                                                          | State                                    | Accuracy target (test)                                                                          |
| ---------------- | ------------------------------------------------------------------ | ---------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `welford.js`     | count, mean, M2, min, max; `merge(a, b)` (Chan et al. parallel)    | 5 doubles                                | Exact to 1e-9 relative vs two-pass on 10⁵ samples                                               |
| `ewma.js`        | EWMA mean and variance, `alpha` or half-life                       | 3 doubles                                | Matches closed form on a step input                                                             |
| `p2.js`          | P² streaming quantile (Jain & Chlamtac 1985), one quantile         | 5 heights + 5 positions (`Float64Array`) | p99 within 3 % relative of exact on 10⁴ seeded log-normal samples                               |
| `hll.js`         | HyperLogLog, precision `p` (default 10 → 1,024 one-byte registers) | `Uint8Array(2^p)`                        | Relative error within 3 × 1.04/√m on 10³, 10⁴, 10⁵, 10⁶ distinct; exact `merge` by register max |
| `cms.js`         | Count-Min sketch, width 256, depth 4                               | `Uint32Array(1024)` = 4 KB               | Overestimate ≤ ε·N with probability ≥ 1 − δ on a Zipf stream (ε = e/256, δ = e⁻⁴)               |
| `cusum.js`       | Two-sided Page CUSUM with reference `k` and limit `h`              | 2 doubles                                | Detects a 1 σ mean shift within the ARL bound in a seeded test                                  |
| `pagehinkley.js` | Page–Hinkley change test                                           | 3 doubles                                | Same seeded shift test as CUSUM                                                                 |
| `hash.js`        | FNV-1a 32 and a Murmur3 `fmix32` finalizer, seeded                 | none                                     | Fixed known-answer vectors                                                                      |

- Every primitive has `toJSON()` and `fromJSON()` with validation, so detectors can export it in baselines (base64 for typed arrays, length-checked on import).
- `cms.js` is LAN-wide (scratch), never per device: 4 KB per device would break the budget.
- **Migration rule.** Existing detectors keep their current state format. A detector moves to a primitive only in its own WP, with the differential golden test passing within D-17 tolerance, or with a SPEC "Defaults shipped" change and a CHANGELOG line. WP-11 does this for the five sample rings named in BENCHMARKS WP-9.8. WP-13 adds the library and does not migrate a detector. Each `fromJSON` has a fuzz target. Page CUSUM (`k = 0.5`, `h = 5`) detects a seeded 1σ shift within 40 samples. Page–Hinkley (`delta = 0.5`, `lambda = 8`) detects the same shift within 60 samples.

## F3. Long-horizon aggregates

The engine reasons in 60-second windows. Three published blind spots (slow scan, 40 % jitter beacon, exfil at 0.9 × limit) live on longer horizons.

- Per device, an optional `horizons` record with an hourly ring of 24 compact rows: `{ bytesOut, bytesIn, flows, newPairsHll }`. `newPairsHll` uses `hll.js` with `p = 8` (256 bytes). About 6.5 KB per device when T1 is on, and nothing when it is off.
- Exposed to detectors as `ctx.horizon(dev).last(hours)` and `.sum(field, hours)`. Read-only.
- Rolled on window close using event time only. A gap longer than 24 h resets the ring and is not an alert.
- Consumers: `slow-scan`, `multi-horizon-exfil` (B21). No live detector reads it in 3.1.
- Option `horizons: false` turns the ring off. `horizons: true` turns it on. When `horizons` is omitted, the ring is on only while `slow-scan` or `multi-horizon-exfil` is actually running. With `shadow: false` those two are not running, so the ring stays off (D-34).

## F4. Explainability

An operator who cannot see why something fired turns the product off.

- `engine.explain(anomalyId)` returns:
  ```ts
  {
    anomalyId, detector, device, ts,
    test: 'gt' | 'gte' | 'lt' | 'new-member' | 'changed' | 'match' | 'sequence',
    observed: number | string,
    threshold?: number,
    formula?: string,              // e.g. 'max(minPorts=15, factor=3 × learnedMax=4) = 15'
    learned?: Record<string, number | string>,
    margin?: number,               // observed / threshold for numeric tests
    evidence: Anomaly['evidence'],
    suppressWith: Array<{ method: 'allow' | 'suppress' | 'relearn', args: unknown[] }>,
  } | null
  ```
- Detectors supply this by adding an optional `explain` object to the draft. Helpers in `packages/core/src/detectors/lib.js`: `explainThreshold` (fills `margin = observed / threshold` when both are numbers), `explainNewMember` (`test: 'new-member'`, `learned: { count, sample }` of the first three values), `explainChanged` (`test: 'changed'`), and `explainMatch` (`test: 'match'`). The engine fills `evidence` and a generic `suppressWith` (`suppress(device, detector, …)`) when the detector gives none.
- The engine keeps the last `explainCap` explanations (default 1,000, LRU, engine-wide). Older ids return `null`.
- `meta.explains: true` marks a detector that supplies `explain`. `spec-coverage` prints `explains: X of Y detectors` and does not fail on a low count. Migration is incremental: WP-15 covers every hard rule, every detector that fired in `eval/fixtures/golden.md`, and the three shadow detectors.
- `suppressWith` must be safe. For a hard-rule detector it never offers `allow` on the triggering value; it offers `suppress` with an `untilTs` of at most 24 h.

**Done when:** every hard rule and the 20 named detectors return a non-null `explain` with `test`, `observed` and either `threshold` or `learned`. Applying the first `suppressWith` entry to a replayed stream removes that anomaly and no other.

## F5. Calibrated confidence (opt-in)

Today `confidence` is a per-detector constant. Incident scores multiply by it, so constants make scores arbitrary.

- Option `calibratedConfidence: false` (default). When true:
  - Numeric threshold tests: `confidence = clamp(0.5 + 0.5 × tanh(kappa × ln(margin)), 0.05, 0.99)`, with `kappa = 1.5`. A margin of 1.0 gives 0.5, and 3× over threshold gives about 0.93.
  - Set-membership tests use `src/data/confidence.json`, a per-detector constant table, which is the current constants moved into one file.
  - Hard rules keep their constants.
- The eval harness reports detection and false positives under both settings. The default flips only on a human decision after a dataset run.

## F6. Cross-device campaigns

Incidents are per device. Kimwolf-style attacks are not: a proxy endpoint pivots into the LAN, then a second device changes behavior.

- Option `campaigns: false` (default). Needs F8 identity, because a LAN flow names the peer by IP.
- **Link rule.** Device A emits a live anomaly at medium or above whose event is a `direction: 'lan'` flow to IP x (or a scan whose target set contains x). x resolves through F8 to device B. B then gets a live anomaly at medium or above within `linkMs` (default 900000, 15 min). The engine links A's and B's open incidents into one campaign.
- Campaign: `{ id, devices[], edges: [{ from, to, via: detectorId, ts }], stages (union), score, severity, firstTs, lastTs, summary }`. Score = max member incident score + 10 per extra device, capped at 100. Severity critical at ≥ 3 devices or ≥ 3 stages.
- Event `campaign` (opened or escalated). Exporters map it like an incident (OCSF `activity_id` 2 on escalation).
- Caps: 256 open campaigns, 64 edges each, close after `incidentWindowMs` with no new edge.
- Replay test `test/replay/kimwolf-lan-pivot.test.js`: a `smart-tv` with `proxy-backconnect` then `lan-via-proxy` to an Android box, then that box's `adb-exposure` and `blockchain-c2`. Expect one campaign with 2 devices and stages c2, spread and impact. `lan-via-proxy` contributes the impact stage.

## F7. LAN communication graph

- Option `graph: false` turns the graph off. `graph: true` turns it on. When `graph` is omitted, the graph is on only while `graph-new-bridge` or `graph-role-change` is actually running. With `shadow: false` those two are not running, so the graph stays off (D-34).
- Nodes are devices. LAN edges are keyed `(src device, dst device, dstPort, proto)` with `{ firstTs, lastTs, flows }`. WAN edges are collapsed to domain family (or `/24` for IPs with no name), `{ firstTs, lastTs, bytesOut }`.
- Caps: 32 LAN edges and 64 WAN families per device, LRU. About 6 KB per device worst case.
- Learned flag per edge, so a detector can ask "was this edge present during learning?"
- `engine.graph({ device?, includeWan? })` returns a JSON snapshot for host UIs. Included in `checkpoint()`.
- Consumers: `graph-new-bridge`, `graph-role-change`, F6.

## F8. Identity resolution (IPv4, IPv6, MAC)

Real gateways see devices as IPv4 leases, several rotating IPv6 privacy addresses, and a MAC. Today a host must map all of that to one device id itself, and a missed IPv6 address looks like a `new-device`.

- **New T4 event `nd`:** `{ type: 'nd', ts, ip, mac, op: 'na' | 'ns' | 'rs' | 'ra', router?: boolean }`. Validation: `ip` must be IPv6, `mac` 48-bit.
- **New `dhcp` fields:** `v6?: boolean`, `duid?: string` (≤ 130 chars), `iaid?: number`.
- Engine table `ip → { mac, source: 'dhcp' | 'arp' | 'nd', lastTs }`, on scratch. Caps: 16 addresses per MAC with IPv6 entries expiring after 24 h of silence, and 50,000 rows total.
- Option `identity: 'off' | 'auto'` (default `off`). With `auto`, an event whose `device` is an IP string that the table maps to a MAC is re-keyed to the MAC. `data.observedAs` keeps the original. A `stats().identity` block reports `{ rows, rekeyed, unresolved }`.
- `engine.resolve(ip)` returns the MAC or `null`.
- Included in `checkpoint()` (scratch table `identity`).
- **Test:** 14 days of a device rotating its IPv6 temporary address every 24 h, with `identity: 'auto'`, produces no `new-device` and no `new-destination` from the rotation. The same run with `identity: 'off'` documents the noise it avoids (count recorded in the test output, not asserted).

## F9. Device class suggestion (never auto-applied)

`class-violation` only works when the host sets a class, and most hosts will not.

- `src/data/class-signatures.json`: per class, weighted behavioral features. Examples:

  | Class             | Feature                                               | Weight |
  | ----------------- | ----------------------------------------------------- | ------ |
  | `camera`          | RTSP 554 or a sustained upload > 1 Mbit/s             | 0.5    |
  | `hvac-controller` | `app` proto `bacnet` or `modbus` as server            | 0.7    |
  | `printer`         | listens on 631, 9100 or 515                           | 0.6    |
  | `nas`             | listens on 445, 2049 or 548                           | 0.6    |
  | `smart-tv`        | browser-class JA4 (host list) and > 30 families a day | 0.5    |
  | `thermostat`      | MQTT publish only, < 50 KB/h                          | 0.4    |

- Scores accumulate during learning. `stats().classSuggestions[device] = [{ class, score, reasons: string[] }]`, sorted.
- `warning` `CLASS_SUGGESTED` once per device when the top score ≥ 0.7 and leads the next by ≥ 0.2.
- **The engine never calls `setDeviceClass` itself.** Auto-applying would let a pre-infected device pick its own class, which is the BADBOX poisoning problem B19 exists to fix. The host or the operator confirms.
- **Done when:** each simulator profile's top suggestion is its own class across seeds 1–3, and no profile gets a suggestion with score ≥ 0.7 for a wrong class.

## F10. Declarative rule language

Hosts and operators need site-specific detections without forking the package. Code plugins (`use()`) already exist, but they run arbitrary code. Rules are data.

```json
{
  "id": "telnet-burst",
  "mode": "shadow",
  "on": "flow",
  "where": { "dstPort": { "in": [23, 2323] }, "direction": { "eq": "out" } },
  "groupBy": ["device"],
  "window": "1m",
  "agg": { "hosts": { "distinct": "dstIp" } },
  "when": { "hosts": { "gt": 5 } },
  "severity": "high",
  "category": "scan",
  "attack": ["T1046"]
}
```

- `engine.loadRules(rules)` validates all rules, then compiles each to an A5 detector with id `rule:<id>`. It replaces the previous rule set atomically, like `loadIndicators`.
- `on`: any event type. `where` operators: `eq`, `ne`, `in`, `nin`, `gt`, `gte`, `lt`, `lte`, `cidr`, `prefix`, `suffix`, `contains` (strings ≤ 64 chars). **No regular expressions** (ReDoS on a gateway), no `eval`, no `Function`.
- `agg`: `count`, `sum(field)`, `max(field)`, `min(field)`, `distinct(field)`. `distinct` is exact up to 1,000 values, then switches to `hll.js` with `p = 10` and sets `data.approximate: true`.
- `window`: `1m`, `5m`, `1h`, `24h` (whole multiples of `windowMs`).
- **Sequences:** `{ "sequence": [ruleA, ruleB, …], "within": "10m", "by": "device" | "srcIp" }`, ordered, at most 4 steps, at most 1,000 open partial matches per rule (LRU).
- `baseline: true` on a `where` field makes the rule learn the field's values during learning and match only values not learned (for example, "a new `dstPort` on `direction: in`").
- `mode` defaults to `shadow`. `live` must be explicit.
- Caps: 256 rules, 10,000 groups per rule (LRU), compiled-rule state included in baselines and checkpoints under its `rule:<id>`.
- `spec-coverage` ignores `rule:` ids.
- Ship `examples/rules/` with five rules that re-express existing detectors (`horizontal-scan` on telnet, `spam-relay`, `tftp-activity`, `adb-exposure`, `ot-dangerous-op`). A test proves each fires on the same replay events as the built-in detector. That test is the correctness oracle for the compiler.

## F11. Operator feedback and labels

C5 specifies `stats().precision` and `NOISY_DETECTOR`. 3.1 makes feedback the bridge from the 30-day pilot to C6 numbers.

- `engine.feedback(anomalyId | fingerprint, verdict, { operator?, note? })`. `verdict` ∈ `tp`, `fp`, `benign-true` (real but expected, such as a firmware update), `unknown`.
- Ring of the last 10,000 records, engine-wide, in `checkpoint()`.
- `engine.exportLabels()` → JSONL lines `{ fingerprint, detector, device, ts, verdict, operator? }`. `eval/run.mjs --labels <file>` scores a pilot capture with those labels, using the C6.2 protocol and Wilson intervals.
- `stats().precision[detector] = { tp, fp, benign, unknown, fpRate, interval }`. `NOISY_DETECTOR` when `fpRate > 0.5` with `n ≥ 10` over 7 days (C5).
- Verify the C5 and A6.1 behavior (`promote`, `BASELINE_PROMOTED`) exists in code. If either is missing, implement it to the existing spec text in WP-17. Do not change the spec text.

## F12. Learning-poisoning guards

Extra `SUSPICIOUS_LEARNING` reasons, added to the B10 table. Warnings only, no anomalies.

| `reason`                  | Fires when                                                                                                                                   |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `ramp`                    | Mean bytes per active window in the last third of learning > 3 × the mean in the first third, with at least 100 active windows in each third |
| `late-family-burst`       | More than 50 % of learned families were first seen in the last 10 % of the learning span                                                     |
| `beacon-born-in-learning` | A destination that meets the `new-beacon` periodicity test was first contacted after 50 % of the learning span                               |

Each needs a firing test and silence on both benign matrices.

## F13. Load shedding

A gateway under a flood must not lose the hard rules because the engine fell behind on DNS entropy math.

- Option `budget: false` (default). Shape: `{ perEventUs: 50, sampleEvery: 64, recoverWindows: 5, clock?: () => bigint }`. `clock` defaults to `process.hrtime.bigint` and is injected in tests.
- Every `sampleEvery` events, the engine measures the mean cost. Over budget: shed one tier of non-hard detectors in this order: T5, T3, T2, T1, then T0. **Hard rules and engine-integrity detectors are never shed.**
- Each shed step emits `warning` `DEGRADED` `{ shed: [ids], perEventUs }`. Recovery is one step back per `recoverWindows` consecutive windows under budget, with `warning` `RECOVERED`.
- `stats().shed` lists what is off now.
- A shed detector still receives `learn()` calls only if the device is learning, so it does not come back with a hole in its baseline. If that `learn()` is itself the cost, it is shed too and `learningQuality` marks the device not `ready`.

## F14. Incremental checkpoints

Full checkpoints can reach 16 MB. Writing that every few minutes wears out router flash.

- Monotonic `stateSeq` on the engine, bumped on every state mutation that `checkpoint()` would capture. Devices and scratch tables carry `dirtySeq`.
- `engine.checkpointDelta(sinceSeq)` → `{ fromSeq, toSeq, devices: {…changed only}, scratch: {…changed tables only}, removed: [ids], watermark, prevHash, hash }`.
- `engine.restore(full)` then `engine.applyDelta(d)` for each delta, in order. A delta whose `fromSeq` is not the current `stateSeq`, or whose `prevHash` does not match, is rejected without mutation.
- HMAC chain: with a key, `hash = HMAC(key, prevHash || canonicalJSON(delta))`.
- **Done when:** for the benign matrix and every replay, a full checkpoint at t0 plus deltas every simulated 5 minutes restores to state deep-equal (excluding `createdAt`) to a full checkpoint at the end. A tampered or reordered delta is rejected and leaves state unchanged (1,000 seeded cases).

## F15. Sharded engine (multi-core)

- `createShardedEngine({ shards: n, inline?: boolean, ...engineOptions })`, using `node:worker_threads`. Same public API as `createEngine`, plus `drain(): Promise<void>`.
- **Routing.** Every device event, including link-layer events, stays on shard `fnv1a32(device) % n` (D-37). Shards share one scratch map, so identity, ARP, fleet-wave, and the other scratch detectors see one table. After each `feed`, pending campaign links, the campaign list, and the campaign sequence are copied onto every shard. `setPeerGroup` can move a device; export merges that device's detector state. Worker threads throw until a Raspberry Pi 4 bench exists.
- Events are batched (default 256 per `postMessage`, or every 10 ms of event time).
- `inline: true` runs the shards in-process with the same routing, which is the deterministic test mode.
- **Done when:** with `inline: true` and `shards: 4`, the benign matrix and every replay produce the same anomaly multiset (by fingerprint and ts) and the same `exportBaseline()` as a single engine. `bench/` reports single-engine versus 4-shard throughput on the 1,000-device line.

## F16. Response hints (text only)

- `anomaly.response?: Array<{ action: 'review' | 'relearn' | 'isolate-device' | 'block-destination' | 'rate-limit', target: string, reversible: true, minConfidence: number }>`, from `src/data/response-map.json` keyed by detector.
- Present only when `createEngine({ responseHints: true })`. Default `false`.
- New package `@hubvik/respond-nftables`: `render(hint, { table, chain, family })` returns nftables rule **text**, with a comment carrying the anomaly fingerprint and an expiry. It never executes anything. `scripts/pack-check.mjs` fails this package if any file requires `child_process`, `node:child_process`, or `worker_threads`.
- No hint is ever generated for `ot-*` detectors except `review`. Blocking a building controller on a false positive can stop HVAC or a chiller (Part D, automatic blocking).

## F17. CLI, replay and report

New publishable package `@hubvik/cli`, zero deps (`node:util` `parseArgs`).

| Command                                                                               | Does                                                                                                                                                                                                |
| ------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `hubvik replay <events.jsonl> [--tiers T0,T1] [--learn 24h] [--lock] [--out a.jsonl]` | Feeds a JSONL event file through the engine and writes anomalies, incidents, campaigns and shadow anomalies as JSONL                                                                                |
| `hubvik report <a.jsonl> --html <file>`                                               | Self-contained HTML (inline CSS, no CDN, no script fetch): per-device timeline, incidents, top detectors, `explain` output for each anomaly                                                         |
| `hubvik doctor <events.jsonl> [--tiers …]`                                            | Lists enabled tiers that never received an event, detectors inactive and why, malformed-field counts, clock disorder, and what `reorderMs` would absorb. `plan` is the 4.3.0 install report (D-166) |
| `hubvik baseline diff <a.json> <b.json>`                                              | What changed in "normal" between two baselines: per device, per detector, added or removed set members and changed stats                                                                            |
| `hubvik baseline verify <file> --key-file <k>`                                        | HMAC verification                                                                                                                                                                                   |
| `hubvik rules check <rules.json>`                                                     | Validates and compiles F10 rules and prints any error with its JSON path                                                                                                                            |

Golden tests use the replay fixtures. The HTML report has a snapshot test with timestamps fixed.

## F18. Metamorphic and property test suite

`packages/core/test/metamorphic/`. These check relations that must hold however detectors are tuned, so they catch logic bugs that example tests miss. Each runs on the all-tier benign matrix (seed 1) and on every replay.

| Relation                | Transform                                                                                    | Must hold                                                                                                                         |
| ----------------------- | -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Time shift              | Add `k × windowMs × 60 × 24 × 7` to every `ts` (whole weeks, so hour-of-week is unchanged)   | Same anomalies, with `ts` shifted by the same amount                                                                              |
| Device rename           | Bijective rename of device ids and MACs                                                      | Same anomalies under the rename. Fingerprints change; the rest of each anomaly does not                                           |
| Checkpoint equivalence  | Split the stream at a random seeded point, `checkpoint()`, new engine, `restore()`, continue | Same anomaly stream as uninterrupted                                                                                              |
| Bounded reorder         | Shuffle events inside each `reorderMs` window with `reorderMs: 5000`                         | Same anomaly multiset as the sorted stream                                                                                        |
| Attack monotonicity     | Multiply the attack magnitude in a replay (hosts scanned, bytes, packets) by 2               | Every threshold detector that fired still fires. `stats` lists the detectors checked                                              |
| Benign idempotence      | Duplicate every benign event of set-membership detectors' consumed types in the same window  | No new anomalies from `new-destination`, `new-port`, `new-protocol`, `new-domain-family`, `new-client-fingerprint`, `cert-change` |
| Shadow non-interference | Enable every B21 row                                                                         | The live anomaly stream and `exportBaseline()` for B1–B20 are unchanged                                                           |

A failure is a detector or engine bug. Fix the code. Never drop a relation or exclude a detector from it. When a relation is wrong for a detector by design (for example, `wrong-time` under a non-week time shift), the exemption goes in the test file with a one-line reason and is listed in `docs/DECISIONS.md`. With `reorderMs: 5000` the engine delivers the shuffled stream in timestamp order (D-26), so the bounded-reorder multiset includes `src-spoof`, `packet-flood`, `proxy-relay`, and `supply-chain-suspect`. D-25 is superseded.

## F19. Adapters and event types

| Package                    | Input                                                                                  | Emits                                |
| -------------------------- | -------------------------------------------------------------------------------------- | ------------------------------------ |
| `@hubvik/adapter-unbound`  | Unbound `log-queries` and `log-replies` lines                                          | `dns`                                |
| `@hubvik/adapter-ipfix`    | IPFIX (RFC 7011) and NetFlow v9 messages from a `Buffer`; template cache capped at 256 | `flow`                               |
| `@hubvik/adapter-openwrt`  | `logread` lines from dnsmasq-dhcp, odhcpd (DHCPv6 and ND), hostapd                     | `dhcp` (v4 and v6), `nd`, `wifi`     |
| `@hubvik/adapter-nftables` | `nft --json monitor` and counter JSON                                                  | `flow` summaries                     |
| `@hubvik/adapter-ssdp`     | Passive SSDP / UPnP lines from a host listener                                         | `discovery`, `app` with proto `upnp` |

- **New T4 event `wifi`:** `{ type: 'wifi', ts, mac, bssid?, ssid?, op: 'assoc' | 'disassoc' | 'deauth' | 'auth-fail', reason?: number }`.
- **App proto set** gains `upnp` and `matter`. Matter events come from the host (for example, a controller's own logs). The core does not parse Matter.
- Every adapter that was written from documentation and not run on real logs says `UNVERIFIED` in its README and source header, like the CICIoT2023 joiner.
- Adapters return events and never call `feed`.

## F20. Exporters

| Package                     | Output                                                                                                                                                    |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@hubvik/export-prometheus` | Text exposition of `stats()`: anomalies by detector and severity, shadow counts, shed tiers, watermark lag, devices learning or watching, memory estimate |
| `@hubvik/export-ecs`        | Elastic Common Schema documents for anomalies, incidents and campaigns                                                                                    |
| `@hubvik/export-mqtt`       | Topic and payload pairs for home-automation hubs; the caller supplies `publish(topic, payload)`                                                           |

`export-ocsf` gains campaign mapping (same class, `activity_id` 2 on escalation) and passes `explain` into `finding_info.desc` when present.

## F21. Privacy and redaction

For hosts that forward anomalies off the gateway.

- Option `redact: { key, fields: ['device', 'dst', 'qname', 'sni', 'srcIp', 'dstIp', 'mac'] }`. Each listed field in emitted anomalies, incidents, campaigns, explanations and evidence becomes `r_` + the first 16 hex characters of `HMAC-SHA256(key, value)`.
- The same value always maps to the same token under one key, so correlation still works off-box.
- Internal state is not redacted. Only emitted objects are.
- Optional `redactMap(token, value)` callback lets the host keep its own reverse table. The core keeps none.

## F22. Per-device time zone

- `engine.setDeviceTimezone(device, ianaZone)`, validated with `Intl.DateTimeFormat` (Node's full ICU).
- When set, `ctx.hour(ts)` and `ctx.day(ts)` return local values for that device. `wrong-time`, `went-silent` active hours and `volume-spike-hourly` then follow daylight-saving changes.
- Unset devices keep today's behavior exactly.
- **Test:** a device in `America/Chicago` learning across the November DST change does not fire `wrong-time` on the shifted hour. The same device without a zone set does (recorded, not asserted).

---

# PART G — FALSE-POSITIVE REDUCTION AND ADVANCED ENGINE (spec 3.3)

Part G is engine and evaluation work. Group A and B sections (0.8.1) add no detector row; group C sections back the B22 rows and wait for the 0.6 gate. The F0 constraints apply unchanged: zero dependencies, no `Date.now()` or `Math.random()` in decisions, validation before mutation, a seeded fuzz target for every new import path, and caps with a test that hits them. Each section names the defect or blind spot it serves, its option, its numbers, its caps, and what makes it done.

## G0. New streaming primitives

Added to `packages/core/src/engine/stats/` with the same contract as F2: `toJSON()` / `fromJSON()` with validation, a known-answer test on a fixed seed, and a fuzz target for `fromJSON` (D-47).

| File         | Primitive                                                                                            | State                          | Accuracy target (test)                                                                   | Group |
| ------------ | ---------------------------------------------------------------------------------------------------- | ------------------------------ | ---------------------------------------------------------------------------------------- | ----- |
| `minhash.js` | MinHash signature, `k = 64` seeded `fmix32` permutations; Jaccard estimate; LSH banding 16 × 4       | `Uint32Array(64)` = 256 B      | Absolute Jaccard error ≤ 0.15 on 95 % of 1,000 seeded set pairs                          | B     |
| `bloom.js`   | Bloom filter, `m = 2^19` bits, `k = 4` (Kirsch–Mitzenmacher double hashing over two seeded `fmix32`) | `Uint8Array(65536)` = 64 KB    | Measured false-positive rate ≤ 1.5 × theoretical (about 1 %) at 50,000 inserted families | C     |
| `hstree.js`  | Half-space trees (Tan, Ting and Liu 2011), streaming, mass-based                                     | `Uint32Array` per tree, see G5 | On a seeded 8-dimension Gaussian stream with 1 % injected outliers, AUC ≥ 0.9            | C     |

## G1. Likelihood-ratio evidence fusion (serves D18)

The C1 score adds `severityWeight × confidence`. That has two faults. Correlated detectors that see one fact inflate it (D6 was a partial fix), and a detector's constant says nothing about how often it is right on real traffic. Evidence fusion scores what each anomaly is worth as evidence.

- Option `scoring: 'additive' | 'lr'`. Default `'additive'`, so nothing changes.
- With `'lr'`, each detector has a log-likelihood ratio `llr = ln(P(fires | attack) / P(fires | benign device-day))` from `src/data/lr.json`.
- **Seed table** (used until fitted values are approved): `llr = 0.04 × severityWeight` (info 0.2, low 0.4, medium 1.0, high 2.0, critical 3.2), plus 1.0 for a hard rule. This keeps the ordering of today's additive score, so switching on `'lr'` without fitted values changes thresholds, not rankings (D-48).
- **Posterior.** `posterior = sigmoid(priorLogit + Σ llr_i × decay_i)`. `priorLogit = ln(0.001 / 0.999) ≈ −6.9` (D-49). `decay_i` is the C1 half-life (6 h). `ack()` halves an anomaly's remaining contribution, as in C1.
- **Correlation control.** Within one `dedupGroup`, or within one `category` inside one window, only the largest `llr` counts. Contributions from one stage are capped at 4.0 nats in total. Each extra distinct stage adds `stageBonus = 1.0`. Every `llr` is clamped to [−3, +6]. No single non-hard-rule detector can reach a posterior of 0.5 alone (D-50).
- **Severity under `'lr'`.** Posterior ≥ 0.8 critical, ≥ 0.5 high, ≥ 0.2 medium, else low (D-51).
- **Fitting.** `eval/fit-lr.mjs` computes, per detector, `ln((tp + 0.5) / (attackInstances + 1)) − ln((fp + 0.5) / (benignDeviceDays + 1))` from `eval/results/*.json` and `exportLabels()` files. It needs ≥ 20 labeled attack instances and ≥ 50 benign device-days per detector, otherwise it keeps the seed value. It writes `eval/results/lr-proposal.json`. It never edits `src/data/lr.json`; a person approves each value as a D-n. Fitting on `eval/evasion/`, `eval/evasion-holdout/` or `eval/adversary/` is forbidden.
- Incident payload gains `posterior` and `contributions: [{ detector, llr, anomalyId }]`. `explain()` on an incident returns the contributions sorted.
- **Done when:** on every replay and on the IoT-23 results, `'lr'` gives an incident-level FP rate per device-day ≤ `'additive'` at equal or higher labeled detection, with Wilson intervals, in `eval/results/fp-reduction.md`. If it does not, `'lr'` stays opt-in and the result is published as measured.

## G2. Two-level output: observations and alerts (serves D18)

Today every `anomaly` is treated as a candidate page. Most should be evidence, not pages. This is the single largest lever on the false positives a person actually sees.

- Option `alerts: false` (default). When true, the engine emits event `alert`:
  ```ts
  { id, kind: 'incident' | 'hard-rule' | 'campaign' | 'digest', refId, device, severity,
    posterior?, score?, template?, summary, anomalyIds: string[], ts }
  ```
- An `alert` is emitted when (a) a hard-rule anomaly fires, (b) an incident crosses the threshold for its device's criticality (G13; `posterior ≥ 0.8` with `'lr'`, `score ≥ 70` with additive, for `normal`), (c) a campaign opens, or (d) a G12 template matches.
- **Re-alert.** One `alert` per incident per escalation step. A further alert for the same incident is held for `realertMs = 6 h` unless its severity rises (D-52).
- **Digest.** After 3 alerts for one device in one UTC day, further non-critical, non-hard-rule alerts for that device that day are folded into one `alert` of kind `digest`, emitted when the day closes. Critical and hard-rule alerts are never folded (D-53).
- The `anomaly` event is unchanged and still emitted. The README tells hosts to page on `alert` and log `anomaly`. Exporters gain an `alertsOnly` option.
- **Done when:** `eval/run.mjs` reports FP per device-day at the anomaly and the alert level for every dataset run, and a test proves that no hard-rule anomaly, campaign or template match fails to produce an `alert`.

## G3. Context annotations (serves D18)

Firmware updates, maintenance and user actions produce the most avoidable false positives, and the host often knows about them in advance.

```ts
engine.annotate(target: string | '*', {
  kind: 'maintenance' | 'firmware-update' | 'user-action' | 'network-change',
  fromTs: number, untilTs: number, detectors?: string[], note?: string, operator?: string,
}): string                                // annotation id
engine.removeAnnotation(id: string): boolean
engine.annotations({ device?, activeAt? }): Annotation[]
```

- **Effect.** Detection is unchanged: every anomaly still fires and is still emitted. Inside an active annotation, a non-hard-rule anomaly from a listed detector (all detectors when `detectors` is omitted) gets `context`, and contributes nothing to incident score, posterior or templates.
- **Never affected:** hard rules, `threat-intel-match`, `ot-dangerous-op`, `ot-value-out-of-range`, `onvif-config-change`, `proxy-sdk-traffic`, `suppression-abuse`. A maintenance window must not hide the attack that uses it.
- **After `firmware-update`.** When it ends, the engine emits `warning` `RELEARN_SUGGESTED` with the detectors that fired new-member tests inside it. It never relearns by itself.
- **Caps.** 64 active annotations per device and 256 for `'*'`. Maximum duration 72 h per device and 6 h for `'*'`. `fromTs` at most 24 h before the watermark. A request over a cap throws `HubvikError` `ANNOTATION_INVALID` (D-54).
- **Abuse.** `warning` `ANNOTATION_ABUSE` when one device gets more than 10 annotations in 7 days, or `'*'` is used more than twice in one UTC day. Every call is an audit record when `audit` is on (G9).
- Annotations come only from the API, never from the event stream. They are included in `checkpoint()`.
- **Done when:** a replay with a 30 MB firmware download inside a `firmware-update` annotation produces no incident from the post-update new-member anomalies, and the same replay with a scan inside a `maintenance` annotation still produces its hard-rule alert.

## G4. Baseline drift monitor

A stale baseline produces a slow trickle of false positives that looks like noise. A drift detector tells "normal changed" apart from "device attacked".

- Option `drift: false` (default). Per watching device, four daily series: destination families per day, log of `bytesOut` per day, distinct ports per day, active hours per day.
- Each series feeds the F2 Page–Hinkley test with `delta = 0.5 σ` and `lambda = 8 σ`, σ from the learning-period Welford of that series (D-55).
- On a crossing: if the device had no anomaly at `high` or above in the last 7 days, emit `warning` `BASELINE_DRIFT` `{ device, series, direction, sinceTs, detectors }`, naming the detectors that read that series. Otherwise attach `data.drift` to the device's open incident, because attack-driven drift is evidence, not staleness.
- It never relearns and never promotes. About 160 B per device.
- **Done when:** the all-tier benign matrix emits at most one `BASELINE_DRIFT` per device over 14 days, and a seeded step change (families × 3 from day 8) emits within 3 days.

## G5. Half-space-tree multivariate model (group C)

Single-feature thresholds miss windows that are unusual only in combination: slightly more flows, slightly more distinct ports, slightly more failed connections, all at once.

- Option `outlier: false` (default). One model per device class (`setDeviceClass`) or per peer group, never per device. A device with neither has no model and stays quiet.
- Features per device window, each `log1p` and divided by the class's learned maximum: `bytesOut`, `bytesIn`, flows, distinct destinations, distinct ports, DNS queries, NXDOMAIN count, failed-connection ratio.
- 10 trees of depth 8, mass refreshed every 250 device-windows. Split dimensions and values come from a seeded hash, so the model is deterministic. About 41 KB per model; cap 16 models engine-wide (D-56).
- Score: the sum of leaf masses. The learned 0.1 percentile of scores comes from F2 P² during learning. The detector face is `multivariate-outlier` (B22). Its `explain` lists the 3 features that put the window into the lowest-mass leaves.
- State lives under baseline key `model:outlier`.

## G6. Behavior sequence model (group C)

- Option `sequence: false` (default). Each event becomes one of 72 tokens: event type (4) × destination in baseline or not (2) × port class well-known / registered / ephemeral (3) × direction (3). The vocabulary is fixed, so it never grows.
- Per device, the 128 most frequent token transitions with their counts (`Uint16` pairs and `Uint16` counts, about 768 B). Others share one smoothing bucket. Surprise is `−log2 P(next | prev)` with add-0.5 smoothing (D-57).
- Window score: mean surprise over the window's transitions. Learned 99.9 percentile from F2 P². Detector face: `sequence-surprise` (B22).
- State lives under baseline key `model:sequence`.

## G7. Threshold sweep and operating points (serves D18, WP-31)

Every threshold in Part B was chosen by hand. A sweep shows what each one costs.

- `eval/run.mjs --sweep <detector>.<param>=<from>:<to>:<step>` replays the dataset once per point (at most 50 points) and writes `eval/results/sweep/<detector>-<param>.json` and `.md`: detection, FP per device-day, both with Wilson intervals, and the precision–recall points.
- `--cost fp=1,miss=20` picks the point with the lowest expected cost and writes it as a proposal. It never changes a default. The cost weights are the person's choice (D-58).
- Parsed events are cached in `eval/.cache/` (gitignored), so a sweep does not re-parse logs.
- A sweep over a threshold where FP rises as the threshold rises is flagged as a probable detector bug in the output.
- Sweeps never run on `eval/evasion/`, `eval/evasion-holdout/` or `eval/adversary/`.
- **Done when:** a sweep of `vertical-scan.minPorts=5:30:5` runs on CICIoT2023 (or on the synthetic corpus, labeled synthetic, when the dataset is absent) and writes both files.

## G8. Adaptive adversary suite

`eval/evasion/` tests a fixed, published set of evasions. A real attacker who has compromised the gateway's host can read the baseline and stay inside it.

- `eval/adversary/`: for each target profile, the generator reads `exportBaseline()` of the target device (white-box) and shapes the attack inside the learned envelope: destinations among learned families or new names in learned CDNs, rates at 0.9 × each learned threshold, timing inside learned active hours, and the learned JA4.
- Goals and budgets: exfiltrate 500 MB in 7 days, scan 1,000 LAN or WAN hosts in 7 days, keep a C2 beacon for 7 days, write one OT setpoint outside its learned range (D-59).
- Output `eval/results/adversary.md`: per goal, whether it was reached without any `alert` (with G2 on) or any anomaly at medium or above. Reached goals are published as **white-box blind spots**, next to the C6.2 evasion results.
- No threshold may be tuned against this suite. A detector that claims to close one of its blind spots is judged on `eval/adversary-holdout/`, with parameters committed before the detector code, as in B21.

## G9. Tamper-evident audit log

hubvik's own API is an attack surface. Whoever can call `allow`, `suppress`, `annotate` or `importBaseline` can silence it, and C5 records those calls without protecting the record.

- Option `audit: false` (default). Each record: `{ seq, ts, kind, operator?, target, argsDigest, prevHash, hash }`. `ts` is the watermark. `argsDigest` is the first 16 hex characters of SHA-256 over the canonical JSON of the arguments.
- Kinds: `allow`, `suppress`, `ack`, `lock`, `relearn`, `forget`, `annotate`, `removeAnnotation`, `loadRules`, `loadIndicators`, `loadTemplates`, `importBaseline`, `restore`, `applyDelta`, `setDeviceClass`, `setPeerGroup`, `setDeviceCriticality`, `promote`, `feedback`.
- `hash = SHA-256(prevHash ‖ canonicalJSON(record without hash))`, or HMAC-SHA256 with the checkpoint key when one is set. Ring of 10,000 records. On eviction the oldest kept record's `prevHash` becomes the anchor, so verification still works (D-60).
- `auditLog({ sinceSeq? })` returns records. `verifyAudit()` returns `{ ok, brokenAt? }`. `restore()` verifies the chain and emits `warning` `AUDIT_BROKEN` on a break. The log is in `checkpoint()` and `checkpointDelta()`.
- `suppression-abuse` (B22) reads it.
- **Done when:** 1,000 seeded tamper cases (edit, delete, reorder, truncate one record) are each caught by `verifyAudit()`, and an untampered 10,000-record ring with eviction verifies.

## G10. Peer-group suggestion (never auto-applied)

`peer-divergence`, `fleet-wave`, `firmware-size-divergence` and the federated rows are blind until the host sets peer groups, and most hosts will not.

- Option `peerSuggest: false` (default). Per device, a MinHash signature (G0) of the learned registrable families plus tokens `port:<n>` for learned destination ports.
- At `lock()` and at each UTC midnight of event time, LSH banding finds candidate pairs. Pairs with estimated Jaccard ≥ 0.6 are joined (union-find). Clusters of ≥ 3 devices become suggestions (D-61).
- `stats().peerSuggestions = [{ groupId, devices, meanJaccard }]`. `warning` `PEER_GROUP_SUGGESTED` once per new cluster.
- **The engine never calls `setPeerGroup` itself.** A compromised device that joined a group by itself could blend into it, the same reason F9 never applies classes.
- **Done when:** on simulator profiles across seeds 1–3, every suggested cluster has class purity ≥ 0.9 and no cluster mixes two classes.

## G11. First-packet flow shape (group C)

ECH hides SNI (B6 caveat) and JA4 lists can be evaded (`ja4-churn`). The sizes and directions of a flow's first packets still identify the client stack and protocol.

- Option `flowShape: false` (default). Reads optional `flow.splt` (A2.1b). Each of the first 4 packets maps to one of 16 signed log-size buckets.
- Per (device, destination family), a learned histogram: 16 buckets of `Uint16`, cap 16 families per device, LRU, about 512 B per device (D-62).
- While watching, compare the learned histogram with the last 20 flows to that family by Jensen–Shannon divergence. The detector face is `flow-shape-change` (B22).
- State lives under baseline key `model:flow-shape`. Inactive when no event carries `splt`; `hubvik doctor` reports that.

## G12. Attack-chain templates

Most real IoT attacks are a short chain of steps that individual detectors already see. A template requires the chain, so one noisy step cannot page alone and the full chain pages at once.

```json
{
  "id": "mirai-loader",
  "steps": [
    { "any": ["inbound-from-wan", "exploit-probe-http"], "minSeverity": "low" },
    { "any": ["exploit-then-download", "update-from-new-source"] },
    { "any": ["horizontal-scan", "brute-force-out"] }
  ],
  "within": "30m",
  "by": "device",
  "ordered": true,
  "llrBonus": 2.0,
  "attack": ["T1190", "T1105", "T1046"]
}
```

- `loadTemplates(list)` validates the whole list, then replaces the set atomically. An unknown detector id, a step count over 6, or `within` over 24 h rejects the set with `TEMPLATE_INVALID`. Templates compile onto the F10 sequence machinery with the anomaly stream as input.
- `by: 'device' | 'campaign'`. Caps: 64 templates, 1,000 open partial matches per template, LRU (D-63).
- On a match: event `template-match` `{ templateId, device, anomalyIds, ts }`. With `'lr'` the incident gains `llrBonus` (clamped to 3.0). With additive scoring the incident is raised to at least `high`. With `alerts: true` a match always produces an `alert`.
- A shadow anomaly may fill a step only when the template sets `allowShadow: true`. The match is then a shadow match: it is counted in `stats().templates` and never alerts.
- Shipped examples in `examples/templates/` (not loaded by default): `mirai-loader` (above); `kimwolf-pivot` (`proxy-sdk-traffic` or `proxy-backconnect` → `lan-via-proxy` → `adb-exposure`, 60 min, by campaign); `dns-c2` (`dga` or `nxdomain-burst` → `new-beacon` or `jitter-beacon`, 6 h); `ot-sabotage` (`ot-recon` → `ot-write-new` → `ot-value-out-of-range` or `ot-dangerous-op`, 2 h); `staged-exfil` (`long-connection` or `reverse-shell-shape` → `slow-exfil`, `multi-horizon-exfil` or `cloud-storage-exfil`, 24 h).
- **Done when:** each example matches its replay (the Kimwolf pivot replay exists; the others get one each), and none matches on the all-tier benign matrix.

## G13. Asset criticality

A false positive on a smart plug and a missed alert on a door lock do not cost the same. The host knows which device is which.

- `setDeviceCriticality(device, 'low' | 'normal' | 'high' | 'safety')`. Default `normal`. In `checkpoint()` and the audit log.
- Alert thresholds (G2) by level. Posterior: low 0.9, normal 0.8, high 0.6, safety 0.5. Additive score: 80, 70, 55, 45 (D-64).
- `safety` devices (locks, alarms, medical, OT controllers): F16 response hints are limited to `review`, as for `ot-*` detectors, and `went-silent` on a watching `safety` device is reported at `high`.
- Criticality never changes detection, anomaly severity, or the `anomaly` stream.

## G14. Order of evaluation (binding)

1. Detectors run and emit `anomaly` or `shadow-anomaly`. Nothing in Part G changes this stream, except the optional A7.2 fields.
2. G3 tags anomalies with active annotations.
3. C1 or G1 updates the incident score or posterior, skipping annotated contributions.
4. G12 templates advance on the anomaly stream and may add `llrBonus`.
5. G13 selects the threshold for the device.
6. G2 decides whether to emit `alert`.

A metamorphic relation is added to F18: **Part G non-interference.** With every 3.3 group A and B option on, the `anomaly` stream (ignoring A7.2 fields) and `exportBaseline()` are byte-identical to a run with them off.

---

# PART H — SEQUENTIAL EVIDENCE AND CONTAGION (spec 3.4)

Part H is engine work. It adds no detector row. B23 is the detector face and it waits for the 0.6 gate (0.9.1). The F0 constraints apply: zero dependencies, no `Date.now()` or `Math.random()` in a decision, validation before mutation, and a cap with a test that hits it. `fdr` defaults off. With it off, the anomaly stream, the incident score, and `exportBaseline()` stay byte-identical to 1.0.0.

## H1. Alpha-investing on the alert path (serves D18)

Foster and Stine, 2008, constant relative bet. This is a wealth rule for which alerts are eligible. It is not a measured false-discovery rate on IoT-23. WP-31 still measures that rate. The procedure does not drop, block, or rewrite traffic. It does not change a detector threshold.

**Option.** `createEngine({ fdr: false })`. Default `false` (D-112 `[PROPOSED]`). `true` runs the rule below. Any other value throws `MUST_BE_A_BOOLEAN`.

**Wealth.** Stored in thousandths so the arithmetic is exact. `wealth0 = 100` (0.10). Payout on a discovery is `40` (0.04). The bet is `phi = floor(wealth / 2)`. Wealth never exceeds 100 and never goes below 0 (D-112 `[PROPOSED]`).

**p-weights**, in the same thousandths (D-87 `[PROPOSED]`). These are ranks, not calibrated probabilities.

| Severity                                                  | Weight |
| --------------------------------------------------------- | ------ |
| high                                                      | 20     |
| medium                                                    | 50     |
| low                                                       | 150    |
| info                                                      | 400    |
| critical                                                  | bypass |
| hard rule (`meta` hard rule, not "fired during learning") | bypass |

**Step.** For each live anomaly, in time order, per device:

1. If `floor(ts / 86400000)` is a new UTC day, set wealth to 100 and clear the ring.
2. A bypass returns `data.fdr = 'bypass'` and does not change wealth or the ring.
3. Otherwise let `p` be the weight. If `phi > 0` and `p <= phi`, the verdict is `discover` and wealth becomes `min(100, wealth - phi + 40)`. Otherwise the verdict is `defer` and wealth becomes `max(0, wealth - phi)`.
4. Push `{ id, verdict }` onto the ring. The ring cap is 64. The oldest entry is dropped and its wealth is not refunded (D-88 `[PROPOSED]`).

The first medium (`p = 50`, `phi = 50`) is `discover` and leaves wealth at 90. The next medium (`phi = 45`) is `defer` and leaves wealth at 45. The one after that is `defer` and leaves wealth at 23. A later high (`p = 20`, `phi = 11`) is `defer` because `20 <= 11` is false. A high on a fresh book (`phi = 50`) is `discover`. A new UTC day starts again at wealth 100.

**What changes when `fdr` is true.**

- Each live anomaly gets `data.fdr` of `discover`, `defer`, or `bypass`. Shadow anomalies are not tested and gain no field.
- The incident score is unchanged. It still sums every anomaly.
- `incident.fdrRaw` is the sum of `severityWeight × confidence` for anomalies in that incident whose verdict is `discover` or `bypass`. It does not decay.
- An `alert` from an incident is held while `round(min(100, fdrRaw))` is under the same bar G2 uses for the additive score (70 at `normal`, and the G13 bars for the other levels) (D-89 `[PROPOSED]`).
- A critical anomaly, a hard rule, a `campaign` alert, and `went-silent` on a device whose criticality is `safety` are not held.
- `checkpoint()` stores the book under `fdr` when it is non-empty. `restore` rejects a malformed book with `CHECKPOINT_FDR_IS_INVALID` and rejects `__proto__`, `constructor`, and `prototype`. `applyDelta` does not carry the book; a delta leaves the in-memory book as it was.

**Done when.** The numeric walk above is a passing test. The ring test hits 64. A forbidden key is rejected. With `fdr: false`, no anomaly has `data.fdr`, the checkpoint has no `fdr` key, and the same four `new-destination` events produce an `alert`. With `fdr: true`, those four are `discover`, `defer`, `defer`, `defer`, and no `alert` is emitted. A checkpoint after the first discovery makes the next medium `defer` on the restored engine.

## H2. Bounded Hawkes intensity (primitive only)

A self-exciting intensity used by `graph-contagion` (WP-54). Shipping the primitive is not itself a detector row.

**State.** `{ times: number[] }`, cap 32, oldest dropped (D-90 `[PROPOSED]`).

**Intensity** at time `ts`, from times already stored:

`0.02 + 0.8 × Σ exp(−ln(2) × (ts − t) / 600000)` for each stored `t <= ts`.

**Threshold.** `excited` is true when the intensity is ≥ 3. Four events one second apart cross it. One event does not. `toJSON` / `fromJSON` round-trip. A bad snapshot throws `HAWKES_STATE_IS_INVALID`. A forbidden key throws `FORBIDDEN_KEY_AT`.

## H3. DoH suffix list

Named in B23. Not loaded, and not a file, until Q-26 is answered and the 0.6 gate is ticked.

---

# PART I — SENSOR JOIN (spec 3.5)

Part I is the `correlate` option in 0.10. It adds no detector row. The F0 constraints apply. `correlate` defaults off. With it off, the anomaly stream and `exportBaseline()` stay as they are in 1.3.1.

The numbers are D-95 to D-98 and they are `[PROPOSED]`. The implementation uses them so the tests have one target.

---

# PART J — EVIDENCE, NOISE, AND OPERATOR INTELLIGENCE (planned)

Part J is planned. It is not built. It adds no detector row. Every option below defaults to today's behavior unless the section says the call is new and opt-in. A default engine's anomaly stream stays the stream that ships today.

## J1. Detector freeze guard

### What it is

A tracked list of every detector id that exists on 2026-10-31, and a check that refuses a new detector file while C10 row 0.6 is unticked.

### Why (which weakness it fixes)

Group C rows were added while row 0.6 was open (0.19, Q-34). The freeze makes the next extra file fail the gate instead of landing quietly.

### API and options (exact names, defaults)

No engine option. New file `scripts/autopilot/detector-freeze.json`: `{ "frozenAt": "2026-10-31", "coreVersion": "3.2.0", "ids": [ ... ] }` with every detector id that exists when the file is first committed, sorted. `scripts/spec-coverage.mjs` and `guard.mjs --verify-spec` both run the check.

### Caps and budget

The file is the id list. It does not add per-device state. D-85 is unchanged.

### Behavior rules

While C10 row 0.6 is unticked, a detector file whose id is not in the list fails with `detector <id> added while the 0.6 gate is open`. The list may grow only in a commit that also ticks C10 row 0.6. If the list grew and row 0.6 is still unticked, the check fails.

### Tests required

An extra fake detector file in a temp copy fails. The current tree passes. Ticking row 0.6 in a temp copy of SPEC makes that extra file pass.

### Done when

The freeze file is committed, both checks fail on an id that is not in the list, and both pass on this tree.

### Out of scope

Promoting a shadow row. Deleting a detector. Changing a threshold, default, severity, cap, or mode.

## J2. Holdout evaluation and per-detector scorecard

### What it is

A named tune/holdout split for IoT-23 captures, and a scorecard that proposes a disposition per detector. The scorecard never edits SPEC, defaults, or detector files.

### Why (which weakness it fixes)

The bogon-destination severity decision and the published false-positive count use the same capture (Q-35). A later number needs a capture that was not used to choose the change.

### API and options (exact names, defaults)

`eval/splits/iot23.json` has two capture lists, `tune` and `holdout`. The `iot23-malware` capture is `tune`. Every other IoT-23 capture on disk is `holdout` (D-150). On 2026-10-31 that list is `iot23-honeypot`. Q-35 is resolved by this split: re-measure on holdout before the 0.6 gate. The split file is committed alone, before any scorecard code.

`eval/run.mjs --split tune|holdout` runs only the captures in that list. A holdout run refuses `--sweep`, `--cost`, and fit-lr.

`eval/scorecard.mjs` writes `eval/results/scorecard.json` and `eval/results/scorecard.md`. One row per detector: `mode` (`live` or `shadow`), `hardRule`, `fires`, `uniqueDetections`, `falsePositives`, `benignDeviceDays`, false positives per benign device-day with a 95% Wilson interval, `split` (`tune` or `holdout`), and `suggestion`.

### Caps and budget

No engine state. The scorecard is a report.

### Behavior rules

`suggestion` is one of `keep`, `review`, `propose-demote`, or `no-data`. A suggestion is a proposal. It never edits a default, a severity, or a detector file. The rule is D-149, approved 2026-10-31. The gate for a detector is its default severity's C6.3 gate: medium is under 1 false positive per benign device-day; high and critical are under 1 false positive per benign device-week, which is under 1/7 per device-day; info and low have no gate. `keep` means `uniqueDetections` is at least 1 and the false-positive rate is under that gate. `review` means `uniqueDetections` is 0 and the rate is under the gate, or the severity has no gate. `propose-demote` means `uniqueDetections` is 0 and the rate is at or over the gate. `no-data` means the detector was never active in any results file. Fewer than 20 attack instances prints `n too small`, not a percentage. That 20 is the existing C6.2 rule. `uniqueDetections` is still counted, and it is printed with that label.

### Tests required

Fixture result files produce an exact scorecard JSON. Wilson math matches known values. The `n too small` path prints that text. Holdout refuses `--sweep`.

### Done when

The split file is committed before the scorecard code. The scorecard has been run on every results file that exists, and that output is committed. `numbers-check` accepts `scorecard.md` because every figure in it is in that file.

### Out of scope

Changing a detector default from a suggestion. Downloading captures. Claiming a holdout rate before a holdout capture exists.

## J3. Option profile

### What it is

`createEngine({ profile })` chooses which live detectors run. Default `'all'` is today's set.

### Why (which weakness it fixes)

A pilot that turns on every live row will page on detectors that have no evidence. A named core set is the set the scorecard still supports, plus the rows that must always run.

### API and options (exact names, defaults)

`profile`: `'all'` | `'core'`. Default `'all'`. Any other value throws `HubvikError` `PROFILE_IS_INVALID`.

`'all'` is byte-identical to today. `'core'` enables only the live detectors listed in `packages/core/src/data/profiles/core.json`. Shadow detectors still follow the `shadow` option. `detectors[id].enabled`, when set, wins over `profile`.

`packages/core/src/data/profiles/core.json` is built by `scripts/build-core-profile.mjs` from the tune scorecard. Membership is D-119: every hard rule (B10), every engine-integrity detector (B11), and every live detector whose tune suggestion is `keep`. If the scorecard has no `keep` row, the file is hard rules plus integrity only. Approving that membership rule is Q-39. The 2026-10-31 tune scorecard had no `keep` row: 17 attack instances and every unique count was 0. That file is the hard-rule list. It is not evidence that those detectors earned a place.

`stats().detectors` uses reason `"profile"` for a detector the profile turned off.

### Caps and budget

No new per-device state. With default `profile: 'all'`, D-85 still applies: the 1,000-device watching median may not rise by more than 0.5 µs. The bench budget is not raised.

### Behavior rules

`'all'` does not change which anomalies fire. `'core'` may emit only a subset. It does not add anomalies the `'all'` engine would not emit on the same input.

### Tests required

`profile: 'all'` leaves `test/diff/` byte-identical. `profile: 'core'` emits a subset of the `'all'` stream on the same input and adds none. Every hard rule still fires during learning under `'core'`. An unknown value throws `PROFILE_IS_INVALID`. `detectors[id].enabled` overrides the profile. Checkpoint and restore keep the profile behavior.

### Done when

Those tests pass, `index.d.ts` names `profile`, and a 1,000-device bench line with `profile: 'core'` is recorded. That line is not a gate.

### Out of scope

Editing a detector file to match the profile. Treating a `keep` suggestion as an approval.

## J4. Package @hubvik/pilot

### What it is

`@hubvik/pilot` version 0.1.0, bin `hubvik-pilot`. One person can run a 30-day pilot on a Raspberry Pi 4 or an OpenWrt box with Node 22 or newer, using the conntrack and dnsmasq adapters, and get labels and a weekly count of anomalies per device-day out of it.

### Why (which weakness it fixes)

The 30-day pilot is an open gate and there is no on-box runner that checkpoints, labels, and writes a week file without a network call.

### API and options (exact names, defaults)

Package `packages/pilot`, bin `hubvik-pilot`, version 0.1.0. Commands: `run`, `label`, `report`, `export-labels`. The README stays UNVERIFIED until `run` has been used on a real device. The README includes Raspberry Pi OS setup, OpenWrt setup, and a privacy note: the package makes no network call, and the files it writes stay on the device.

`run` follows the conntrack log and the dnsmasq log. It handles rotation and partial lines. The engine is created with `reorderMs` 5000 (the existing example value for merged sources, not a new core default), `shadow` true, and `alerts` true. `Date.now` is allowed in this host. It is not allowed in core.

`label` appends a line to an inbox. The `run` process applies that inbox with `engine.feedback`.

`report` writes a weekly markdown file. Every number in it is computed from the files on disk: false positives per detector with a 95% Wilson interval, and anomalies per device-day.

`export-labels` writes the labels the inbox applied, in the shape `engine.exportLabels()` already uses, so a later eval can read the file. It does not open a network connection.

### Caps and budget

D-120 the follower polls every 1000 ms from the last byte offset. D-121 `flush(now)` every 60 s with the host clock. D-122 `checkpointDelta` every 300 s to `<state>/deltas/<seq>.json`. D-123 a full checkpoint every 6 h to `<state>/checkpoint-<ts>.json`, keep the newest 2, delete deltas older than the newest full. D-124 daily JSONL files are kept 35 days. D-125 `<state>/status.json` every 60 s. D-126 the run process reads the label inbox every 60 s. D-127 at most 1,000 inbox lines are processed per minute. D-128 the events file stops at 100 MB per day. D-129 the weekly report prints `n too small` when a detector has fewer than 10 labels.

Writes are atomic: write a temp file, then rename. Core stays zero-dependency. This package does not add a core dependency.

### Behavior rules

The follower polls from the last byte offset. If the log shrinks or its inode changes, it reopens from byte 0. A partial last line is kept until it is complete. On start, the newest full checkpoint is restored, then newer deltas are applied. Daily event files are JSONL. SIGTERM flushes, writes a full checkpoint, and exits 0. The package does not open a socket.

### Tests required

Rotation, a partial line, restore on start, the label inbox applied by `engine.feedback`, a weekly report whose numbers come from the fixture files, the 35-day cleanup, the inbox and daily size caps, and a clean SIGTERM.

### Done when

Those tests pass, and pack-check, no-dynamic, publint-lite, knip, and api-snapshot cover the package. The README still says UNVERIFIED.

### Out of scope

A network upload. A Raspberry Pi measurement. Auto-lock. A new detector row.

## J5. Device bench

### What it is

`bench/device.js` and `npm run bench:device`. A person pastes the printed block. The script does not write `docs/BENCHMARKS.md`.

### Why (which weakness it fixes)

The Raspberry Pi 4 row is still empty. An x86 number must not be pasted into it by mistake.

### API and options (exact names, defaults)

No engine option. The script prints one markdown block. The block has the host facts (`node` version, `os.platform`, `os.arch`, CPU model, total memory) and three bench lines: the 1,000-device watching line, the 200-device 7-day line, and the 200-device 7-day `shadow: true` line. `bench/run.js` also prints a 4-shard line. That line is not one of these three.

### Caps and budget

It does not change the bench budget. D-85 is unchanged. The printed line is not a gate.

### Behavior rules

On a host whose `os.arch` is not `arm64` or `arm`, the script also prints `This is not a Raspberry Pi measurement.`

### Tests required

The block contains the host facts and the three lines. A non-ARM run contains that sentence. The script does not write `docs/BENCHMARKS.md`.

### Done when

The command prints the block and the warning on a non-ARM host, and it does not modify `docs/BENCHMARKS.md`.

### Out of scope

Recording the x86 run as a Raspberry Pi result. Raising the 12 µs or 120 KB gate.

## J6. Detector families

### What it is

Opt-in grouping so an incident counts one overlapping behavior once. The anomaly stream does not change.

### Why (which weakness it fixes)

Several detectors describe one behavior. An incident can add the same story more than once and page more than once.

### API and options (exact names, defaults)

`families`: `false` | `true`. Default `false`. With `false`, scoring stays as it is today and `test/diff/` stays byte-identical.

Family membership lives in `src/data/families.json` D-130. The lists below are the proposed membership. Each id has a file in `packages/core/src/detectors/` on 2026-10-31.

- `beacon`: `new-beacon`, `jitter-beacon`, `spectral-beacon`, `beacon-change`
- `flood`: `packet-flood`, `egress-flood`, `dispersed-flood`, `scatter-udp`
- `dns-channel`: `dns-tunnel`, `txt-channel`, `dga`, `nxdomain-burst`
- `proxy`: `proxy-relay`, `proxy-backconnect`, `proxy-fanin`, `proxy-sdk-traffic`, `lan-via-proxy`
- `scan`: `horizontal-scan`, `vertical-scan`, `slow-scan`, `fan-out`, `failed-connection-ratio`, `lan-sweep`

With `families: true`, incident scoring and the alert path take the highest `severityWeight × confidence` per family per device per window, the same way `dedupGroup` already counts once. Each anomaly gains `data.family` only while the option is on. Hard rules still always alert.

### Caps and budget

One small JSON file. No new per-device map beyond the family id already stored on the anomaly when the option is on. Default `false` must not move the 1,000-device median by more than 0.5 µs (D-85).

### Behavior rules

The anomaly objects that fire with `families: false` are the ones that fire today. `families: true` does not drop an anomaly from the stream. It changes incident and alert accounting only. Staying opt-in until a pilot shows fewer alerts with no lost incident is Q-40.

### Tests required

`test/diff/` byte-identical with `false`. On the all-tier benign matrix and every replay, incident counts and alert counts with `true` are less than or equal to the counts with `false`, and no replay loses its incident.

### Done when

Those comparisons pass and the family file matches D-130.

### Out of scope

Removing a detector. Changing a severity. Turning families on by default.

## J7. Explain coverage for every live detector

### What it is

Every live detector sets `meta.explains` so an operator can read test, observed, and threshold or learned.

### Why (which weakness it fixes)

`scripts/spec-coverage.mjs` reports `explains: 64 of 170 detectors` on 2026-10-31. A live row without `explains` cannot say what was compared.

### API and options (exact names, defaults)

No new option. `meta.explains` is already the flag. Each explain has `test`, `observed`, and `threshold` or `learned`.

### Caps and budget

No new state. D-131 once 3.4.0 ships, `spec-coverage` fails when live explain coverage is below 100%. That 100% is a target for the check. It is not a detection rate.

### Behavior rules

Shadow detectors are not required to explain. A live detector that already explains is unchanged. Filling a missing explain does not change the anomaly the detector emits.

### Tests required

`spec-coverage` fails a temp tree where one live detector has no explain, and passes when every live detector has `test`, `observed`, and `threshold` or `learned`.

### Done when

The live set is at that target and the check enforces it.

### Out of scope

New detector rows. Changing a threshold in order to write the explain text.

## J8. Operator advice text

### What it is

Static plain-English notes returned by `explain(id).advice`. No detection logic changes.

### Why (which weakness it fixes)

An explain line names the comparison. It does not tell the operator what to check or what else could cause it.

### API and options (exact names, defaults)

`src/data/advice.json`: per live detector `{ "meaning": string, "check": string[], "benignCauses": string[] }`. `explain(id).advice` returns that object. Shadow detectors may omit an entry. No new engine option. Absent advice does not change the anomaly.

### Caps and budget

D-132 `check` has at most 3 steps. D-133 `benignCauses` has at most 3 strings. D-134 each string is at most 200 characters. D-135 the file is at most 40 KB and stays inside the existing 200 KB `src/data` cap. No detection-rate claim in any string.

### Behavior rules

The text is data. It does not affect scoring, alerts, or which detector fires.

### Tests required

A test fails if a live detector has no advice entry. A test fails if a string or the file breaks D-132 through D-135.

### Done when

Every live id has an entry inside those caps, and `explain(id).advice` returns it.

### Out of scope

Generated advice. A network lookup. Advice that cites a false-positive rate.

## J9. Coverage, self-test, lock readiness, and signed model packs

### What it is

One release. `coverage` says which techniques the logs already fed can support. `selftest` runs canned attacks on a throwaway engine. `readiness` says whether the host should consider `lock()`. The engine never calls `lock()` itself. The host may load a signed device-model pack so a device of a known class does not start from an empty baseline. The pack is off by default. The old J11 name is not a separate item (D-156).

### Why (which weakness it fixes)

A catalog of 170 ids does not say which of them can fire on the tiers this host actually sends. The host should see that before an incident. Learn-then-watch also treats traffic during learning as normal, so a device that is already compromised during learning becomes the baseline. The operator needs a reason to wait.

### API and options (exact names, defaults)

`engine.coverage(now)` reads state the engine already has. It does not detect. It returns:

- `tiers`: per tier `{ enabled, eventsSeen, lastTs, silent }`
- `detectors`: per detector `{ active, reason, mode }`
- `techniques`: per ATT&CK id in `attack-map.json` `{ detectors, coveredLive, coveredShadow, blockedBy }` where `blockedBy` names the missing input, for example `tier T2 never seen`
- `summary`: counts of techniques covered live, shadow-only, and blind

`engine.selftest({ scenarios?: string[] })` runs canned scenarios from `src/data/selftest.json` through a separate throwaway engine built with the same options and tiers. It does not touch the live engine's state and does not emit on the live engine. Each result is `{ scenario, expectedDetectors, fired, missing, missingReason }`.

The scenario names in that file are: horizontal scan, egress flood, DNS tunnel, new beacon, ARP gateway claim, OT dangerous op, proxy backconnect.

CLI, in `@hubvik/cli`, prints the same text: `hubvik coverage <events.jsonl>` and `hubvik selftest`.

No new option for the score. `stats().learningQuality[device]` gains `readiness`: `{ score, reasons, suggestLock }`. `score` is an integer from 0 to 100. `reasons` is an array of strings. `suggestLock` is a boolean. Warning `LOCK_SUGGESTED` once per device when `suggestLock` becomes true. `lock()` is still only called by the host.

The score is computed from data the engine already keeps: active days, active windows, the new-family rate over the last 48 h of learning, open `SUSPICIOUS_LEARNING` reasons, hard-rule anomalies during learning, and class-violation hits.

### Caps and budget

D-136 at most 16 scenarios. D-137 at most 10,000 events per scenario. D-139 synthetic devices use reserved ids `__selftest-<n>` and documentation addresses `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`. The throwaway engine is discarded. Default calls do not change the live stream, so D-85 is unchanged for an engine that never calls `selftest`.

No new map for the score. The fields sit on the learning-quality object that already exists. D-138 `suggestLock` is true only when `score` ≥ 80, there is no open `SUSPICIOUS_LEARNING` reason, there is no hard-rule anomaly during learning, and the new-family rate in the last 48 h is ≤ 1 per day. The score is 100 or 0 (D-159). It is 100 only when the device is watching, `suspicious` is empty, no hard-rule detector fired during learning, class-violation hits are 0, `windowsActive` is at least `minLearnWindows`, the device is not shed, and families first seen in the last 48 h are at most 2. Otherwise the score is 0. D-138 is the suggestLock rule (D-146). Partial weights are not used.

Option `modelPack` is `false` or `true`. Default `false`. With `false`, `loadModelPack` throws `MODEL_PACK_IS_OFF` and changes nothing.

`engine.loadModelPack(pack, { verify })` requires `verify`. The pack uses the A6 signature: `sig.alg` is `HMAC-SHA256`, and the mac is HMAC-SHA256 over the canonical body with `sig` removed (`node:crypto`, no new dependency). A missing signature, a bad mac, a version other than 3, a missing `model` string, a string over 255 characters, or a `__proto__`, `constructor`, or `prototype` key throws and changes nothing.

`model` must be a class id that already exists in the class file. One pack is stored per class. A second load for the same class replaces the first. An unknown class is rejected. There are nine class files today, so nine is the current bound. That bound is the class list, not a new threshold.

The pack copies detector state onto a device only when `modelPack` is true, the host has already called `setDeviceClass` with that class, and the device has no detector state yet. It does not assign a class. It does not call `lock()`. It does not change `learnMs`. Learning still runs. Hard rules still fire during learning. `fleet-baseline-poisoning` still reports a destination in the pack that no local peer learned.

The package contains no model-pack file. There is no pilot corpus to put in one. The host supplies the pack.

### Behavior rules

`coverage` and `selftest` are opt-in calls. They are not on the feed path. `exportBaseline()` and the anomaly stream of the live engine are unchanged by a selftest. The lock warning is not an anomaly. It does not change the anomaly stream. It does not lock the device. `loadModelPack` is not on the feed path. With `modelPack` false, the anomaly stream stays as it is today.

### Tests required

On a T0-only engine, T1 and T2 scenarios are `missing` and `missingReason` names the tier. On an all-tier engine every scenario fires. `exportBaseline()` and the anomaly stream are byte-identical before and after `selftest`. On the benign matrix every device reaches `suggestLock` by day 7. Every replay that has an attack during learning keeps `suggestLock` false, with a reason that names that attack.

With `modelPack` false, `loadModelPack` throws and state is unchanged. A bad or missing signature leaves state unchanged. A device with no class is unchanged. A device that already has detector state is unchanged. A device the host classed, with empty detector state, receives the pack. The engine does not call `lock()`. `learnMs` is unchanged. `fleet-baseline-poisoning` still fires when the pack contains a destination no local peer learned.

### Done when

Those checks pass. The scenario list and the caps are approved (Q-41, D-145). The score is 100 or 0 under D-159. D-138 records the suggestLock thresholds. The model pack follows the rules above (D-156). No model file is added under `src/data`.

### Out of scope

Running selftest against the live device table. Packet capture. Automatic `lock()`. Changing `learnMs`. A model file shipped inside the package. Assigning a class from the pack. A new detector row. The names in 0.21 still wait until C10 row 0.6 is ticked.

## J11. Moved into J9

No work package. The signed device-model pack is part of J9 (D-156). A new detector row still waits until C10 row 0.6 is ticked.

---

# PART D — DELIBERATELY NOT INCLUDED

| Idea                                                                | Why not                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Payload signatures / DPI                                            | Suricata and Snort already do this with thousands of maintained rules. Use their output as T3 input instead of competing.                                                                                                                                                                                            |
| Deep-learning anomaly models in core                                | Need training data per device type, are hard to explain to an operator, and would break the zero-dependency and small-memory goals. If wanted later: a separate `@hubvik/ml` package that consumes the same events and emits `anomaly` with `confidence`. Must beat the statistical detectors on C6 metrics to ship. |
| Packet capture                                                      | Needs native bindings and root. The gateway already has better tools (conntrack, eBPF, Zeek).                                                                                                                                                                                                                        |
| Automatic blocking                                                  | A false positive on a lock, alarm or medical device can cause real harm. The engine never does. `hubvik/enforce` does, as an optional part, with `dryRun` on by default and a `protect` list (0.23).                                                                                                                 |
| TLS interception                                                    | Breaks device certificate pinning, creates a huge liability, and is unnecessary for metadata detection.                                                                                                                                                                                                              |
| Bundled threat feeds                                                | License terms and API key rules change. A stale feed baked into an npm package is worse than none.                                                                                                                                                                                                                   |
| Automatic class assignment                                          | A pre-infected device would choose its own class. F9 only suggests; the host or operator confirms.                                                                                                                                                                                                                   |
| Regular expressions in F10 rules                                    | ReDoS risk on a single-threaded gateway process. Prefix, suffix and contains cover the cases seen so far.                                                                                                                                                                                                            |
| Executing response hints                                            | F16 renders text. The core and `respond-nftables` never run it. See 0.23 for approved blocks.                                                                                                                                                                                                                        |
| Promoting B21 rows without evidence                                 | A shadow row goes live only through the 0.5 shadow rule. A synthetic replay alone is not evidence.                                                                                                                                                                                                                   |
| Automatic threshold changes from labels or sweeps (3.3)             | G1 fitting and G7 sweeps write proposals. A person approves each number as a D-n. A gateway that retunes itself can be trained by an attacker.                                                                                                                                                                       |
| Automatic peer groups (3.3)                                         | G10 only suggests. A device that joins a group by itself can blend into it.                                                                                                                                                                                                                                          |
| Annotations from the event stream (3.3)                             | Only the API sets annotations. A log line must never be able to switch scoring off.                                                                                                                                                                                                                                  |
| Isolation forests, autoencoders or other batch models in core (3.3) | G5 half-space trees are the only multivariate model allowed in core: streaming, bounded, deterministic and explainable. Anything heavier belongs in the separate `@hubvik/ml` package described above.                                                                                                               |
| Fitting or tuning on evasion and adversary suites (3.3)             | `eval/evasion/`, `eval/evasion-holdout/` and `eval/adversary/` measure blind spots. Tuning against them would hide the blind spots they exist to show.                                                                                                                                                               |
| Automatic wealth changes to a detector threshold (3.4)              | H1 changes which `alert` events are eligible. It does not change a detector default. A gateway that retunes a threshold from wealth can be trained by an attacker                                                                                                                                                    |
| Building B23 before the 0.6 gate (3.4)                              | Rule 0.1. The H2 primitive may ship. The detector face may not                                                                                                                                                                                                                                                       |

---

# Appendix — v1 acceptance tests (still required for 0.1)

- [x] `flush()` offset 30 s from window boundaries yields the same alerts as boundary-aligned flushes.
- [x] Idle-heavy learning period: volume threshold counts silent windows.
- [x] 1 M distinct `dst` values keep heap growth bounded.
- [x] `importBaseline` with `__proto__`, oversize arrays or mismatched `windowMs` throws and leaves state unchanged.
- [x] `allow()` suppresses further `new-destination` for that host.
- [x] `relearn()` emits nothing until `learnMs` passes, then emits `learned`.
- [x] A throwing listener does not stop processing.
- [x] Non-UTC `hourOf`: `wrong-time` fires once per local day.
- [x] Realistic camera volume (~15 MB/window) produces no `volume-spike` in a normal week.

- [x] Added for 0.2+: one test per detector for "fires on attack", "silent on benign", "respects caps", and "survives export/import". Hard-rule detectors also get a "fires during learning" test.

---

# PART E — WORK PACKAGES FOR THE CODING AGENT

Do these in order. One WP per session unless the human says otherwise. Each WP: write the SPEC/CHANGELOG lines it needs first (most are already in this file), implement, test, run the gate, record the numbers in `docs/BENCHMARKS.md` and the choices in `docs/DECISIONS.md`, then **stop**.

Standing rules from `docs/RULES.md` and `CONTRIBUTING.md` still apply: zero runtime deps, no `Date.now()`/`Math.random()` in tests, caps with a test that hits them, no invented metrics, no publish/push/commit unless asked, no JA4 computation, no bundled feeds.

Gate for every WP:

```
export PATH="$HOME/.nvm/versions/node/v24.21.0/bin:$PATH"
npm run gate && npm run demo
```

### WP-0 — Spec/code reconciliation tooling (D10, D11, D12)

- [x] `scripts/spec-coverage.mjs` as described under "Catalog total". Add to `npm run gate`.
- [x] Add `meta` to every detector file. Values come from the SPEC rows; where a row and the code disagree, the code wins only for numbers listed in "Defaults shipped in 0.x"; anything else goes to `docs/QUESTIONS.md`.
- [x] Accept `type: 'discovery'` in `validate.js` (A2.1a). Test: valid event accepted, bad `proto` dropped as `FIELD_DROPPED`.
- [x] Generate the detector catalog in `docs/features.md` from `meta` + `defaults`.
- [x] **Done when:** `spec-coverage` passes and lists `identity-change` and the B20 rows as "Rel 0.5, not yet implemented" without failing (they become failures once core is bumped to 0.5.0).

### WP-1 — All-tier benign matrix (D1). Highest-value item in this spec.

- [x] New `packages/core/test/benign-matrix-tiers.test.js`: `tiers: ['T0','T1','T2','T3','T4','T5']`, every class in `test/fixtures/profiles.js` plus the new `smart-tv` profile, 14 days × 3 seeds, simulator emitting every tier the profile has. Assertion: zero anomalies at `medium` or above; anomalies at `low`/`info` are listed in the test output.
- [x] Extend `sim.js` so every profile emits realistic T1–T5 events (flows with both directions and TCP outcomes, DNS with answers and TTLs, TLS with stable JA4 and issuer, ARP/DHCP renewals with lease changes, BACnet reads and scheduled writes for `hvac-controller`, MQTT publishes for `thermostat`). Profiles must include the ordinary noise that breaks naive detectors: DHCP lease renewals with a new IP, CDN answers rotating within one family, NTP to two pool servers, a firmware download of 30 MB once in 14 days.
- [x] **Expect failures.** For each failing detector: fix the detector logic if it is wrong; if a threshold must move, change SPEC "Defaults shipped" + CHANGELOG in the same commit and record the before/after in the CHANGELOG. Never weaken the assertion, never exclude a detector from the run.
- [x] **Done when:** the new test passes with no detector excluded, and the CHANGELOG lists every threshold that changed and why.

### WP-2 — Event time (D2, D3)

- [x] Watermark, `reorderMs`, `LATE_EVENT`, `flush()` to watermark, `tick()` (A2.3, A4.1).
- [x] Move `went-silent` to `tick()` (B11 fix). Tests: unplugged camera alerts once after the learned limit at a `tick(now)` inside its active hours; no alert at a tick outside active hours; no alert after `forget()`; a restart that ticks months later at the watermark does not alert.
- [x] Reorder tests: two adapters' events interleaved with ≤ 2 s skew and `reorderMs: 5000` → no `clock-jump`, same anomalies as the sorted stream; skew 10 s → one `clock-jump`.
- [x] **Done when:** the six prototype tests and both benign matrices pass unchanged.

### WP-3 — Silent-blindness and learning quality (D4, D5)

- [x] `tier-silent` (B11, B20). `SUSPICIOUS_LEARNING` with the reason table in B10; rename the existing learning warnings to it (CHANGELOG: breaking warning-code change). `stats().learningQuality`, `minLearnWindows`, `LEARNING_EXTENDED`, `LOCKED_UNREVIEWED`.
- [x] **Done when:** a test with T2 enabled and DNS events stopping for 6 h fires `tier-silent` naming the DNS detectors; each `SUSPICIOUS_LEARNING` reason has a firing test and the benign matrices emit none.

### WP-4 — Anomaly evidence, fingerprint, dedup (D6)

- [x] A7.1 fields, C1 dedup rule, `evidence: false` option, `index.d.ts` update.
- [x] **Done when:** the `0.0.0.0` answer still yields both detector anomalies (existing test unchanged) but the incident score counts one; fingerprint is identical across an `exportBaseline`/`importBaseline` restart for the same fact.

### WP-5 — `identity-change`

- [x] B20 row. `dhcp.fingerprint` field (A2.1a). Learn per MAC, alert while watching. Cap 5,000 MACs on `ctx.scratch`, included in `checkpoint()` once WP-7 lands.
- [x] **Done when:** the standard four detector tests exist (fires, silent on benign all-tier, cap, export/import).

### WP-6 — B20 detectors and `smart-tv` class (D8)

- [x] `egress-flood`, `proxy-sdk-traffic`, `proxy-sdk` indicator type, `smart-tv` class JSON and profile, `packet-flood` `data.bytesPerPacket`, `dedupGroup: 'flood'`.
- [x] Replay test `test/replay/large-udp-flood.test.js`: 1,400-byte UDP at 60,000 packets per window to one public address → `egress-flood` fires, during learning too.
- [x] Replay test `test/replay/smart-tv-proxy-sdk.test.js`: smart TV contacts a `proxy-sdk` indicator, then `lan-via-proxy` shape → medium `proxy-sdk-traffic` with `consentPossible: true`, then critical `lan-via-proxy`, one incident.
- [x] **Done when:** both replays pass and the all-tier benign matrix still passes.

### WP-7 — Checkpoint and restore (D7)

- [x] `checkpoint()` / `restore()` (A4.1) including scratch tables. HMAC via the same key path as baselines.
- [x] Test: learn ARP bindings, checkpoint, new engine, restore, attacker claims the gateway IP first → `arp-spoof` fires (it would not without the restore).
- [x] Fuzz-style test: 1,000 seeded corrupt checkpoints are rejected and leave state unchanged.

### WP-8 — Phase 5 hardening

- [x] Fuzz (`fuzz/feed.fuzz.js`, `fuzz/baseline.fuzz.js`, `fuzz/checkpoint.fuzz.js`, `fuzz/mutate.fuzz.js`), 100,000 seeded inputs each. Every accepted mutation keeps collection caps, leaves `Object.prototype` clean, and survives `export` → `import` → `export` byte for byte (`createdAt` fixed).
- [x] Bench with **all tiers on**. Feed 1,000 devices past `learnMs`, call `lock()`, then time `feed()` in the watching state. Proxy budgets on x86 CI: the requirement is median `feed()` < 10 µs and < 100 KB per watching device. The gate is 20% above that, median `feed()` < 12 µs and < 120 KB per watching device. The bench exits non-zero when a budget is missed. `npm run gate` runs check, coverage, pack-check, spec-coverage, fuzz, then this bench. It finishes every step and, when any step failed, exits non-zero and lists those steps.
- [ ] Raspberry Pi 4 numbers are run by the human and pasted into `docs/BENCHMARKS.md`.
- [x] Bump core to `0.5.0` only after WP-0 to WP-8 pass. Stop.

### WP-9 — Evaluation harness (0.6). Requires the human's explicit "go".

- [x] `eval/run.mjs`
- [x] IoT-23 label joiner
- [x] CICIoT2023 label joiner
- [x] IEEE DataPort ARP label joiner
- [x] CICIoMT2024 label joiner
- [x] C6.2 protocol: Wilson intervals, ablation, and the evasion suite
- [x] Detection numbers copied into a README from the result files
- [ ] C6.3 false-positive gates met for every default-on detector

### WP-10 — `export-ocsf` version option (0.6)

- [x] C3 table. Test against the vendored 1.4.0 required-field fixture.

### Work packages for spec 3.1 (WP-10.2 to WP-26)

Same rules as WP-0 to WP-10: one WP per session unless the human says otherwise. Write the SPEC and CHANGELOG lines first, implement, test, run the gate plus `npm run demo`, record the numbers in `docs/BENCHMARKS.md` and the choices in `docs/DECISIONS.md`, then stop. A WP that changes the anomaly stream of a B1–B20 detector must either pass `test/diff/` within D-17 tolerance or carry a "Defaults shipped" change. Every new option is in `index.d.ts` and `docs/DEVELOPERS.md`.

#### WP-10.2 — Multicast hygiene

- [x] Measure first. `packages/core/test/detectors/multicast-hygiene.test.js` learns every rich profile for 7 days with `discovery: false`, calls `lock()`, then feeds 2 days with `discovery: true` and one IPv6 flow to `ff02::fb:5353`. Record every detector that emits any severity because of those flows.
- [x] Apply the "Multicast and broadcast destinations" rule in Defaults shipped in 0.8.
- [x] **Done when:** that test shows zero anomalies of any severity from the discovery flows, the all-tier benign matrix with `discovery: true` has zero at medium or above, and `test/diff/` stays byte-identical.

#### WP-11 — Memory budget (D13). Blocks everything below.

- [x] Precondition: the human answers **Q-8**. Until then, stop at the first step that needs the acceptance-test change.
- [x] Finish WP-9.9: `volume-spike`, `fan-out` and `volume-spike-hourly` keep F2 `welford.js` state. Baseline version 3 (D-16). Version 2 and version 1 still import.
- [ ] Move `upload-ratio-shift` and `failed-connection-ratio` history rings to `welford.js` the same way. Not done: both still keep capped sample rings, recorded in `docs/BENCHMARKS.md`, because a Welford of every window would not match the golden.
- [x] Profile `update-over-cleartext` (12.99 KB/device in WP-9.8) and `beacon-change`. Record the structure that holds the bytes. Fix it only if the stream stays within D-17 tolerance.
- [x] **Done when:** the 200-device 7-day `bench/run.js` line is under 100 KB retained (heap + ArrayBuffers) per device, `test/diff/` passes within D-17 tolerance, and `docs/BENCHMARKS.md` has the before and after per structure. If 100 KB is not reached, record the number and stop. Do not raise the budget and do not lower a cap.

#### WP-12 — Shadow mode and canaries (F1)

- [x] `meta.mode`, `shadow-anomaly` event, `stats().shadow`, `SHADOW_PROMOTED_BY_HOST`.
- [x] `canary` option, `stats().canary`, cap 4.
- [x] `spec-coverage` reads B21's mode and fails when a B21 file's `meta.mode` is not `shadow`.
- [x] **Done when:** the F1 done-when holds, and a test registers a dummy shadow detector that fires on every event and proves the live stream, incidents and baseline are byte-identical to a run without it.

#### WP-13 — Streaming statistics library (F2)

- [x] All eight primitives with their accuracy tests, `toJSON` / `fromJSON`, and fuzz targets for `fromJSON`.
- [x] No detector migrates in this WP except as WP-11 already did.
- [x] **Done when:** every accuracy row in F2 is a passing test with a fixed seed, and coverage stays ≥ 90 % lines and ≥ 80 % branches.

#### WP-14 — Metamorphic suite (F18)

- [x] All seven relations. Shadow non-interference uses the WP-12 dummy until B21 rows exist, then every implemented B21 row.
- [x] Expect failures. Fix the code. Each exemption gets a one-line reason in the test and a `DECISIONS.md` entry.
- [x] **Done when:** every relation passes on the all-tier benign matrix (seed 1) and every replay.

#### WP-15 — Explainability (F4)

- [x] `explain()`, `explainCap`, `meta.explains`.
- [x] Explanations for all hard rules and the 20 detectors that fired most in `eval/fixtures/golden.md` (list them in the progress note).
- [x] **Done when:** the F4 done-when holds.

#### WP-16 — Identity resolution (F8)

- [x] `nd` event, `dhcp.v6` / `duid` / `iaid`, identity table, `identity: 'auto'`, `resolve()`, checkpoint table.
- [x] Simulator: an IPv6 temporary address rotating daily on every rich profile.
- [x] **Done when:** the F8 test passes and both benign matrices still pass with `identity: 'auto'`.

#### WP-17 — Feedback, labels, promotion check (F11)

- [x] `feedback()`, `exportLabels()`, `stats().precision`, `eval/run.mjs --labels`.
- [x] Verify A6.1 promotion and C5 `NOISY_DETECTOR`. If missing, implement exactly as written.
- [x] **Done when:** a seeded test labels 20 anomalies, `exportLabels()` round-trips, and `eval/run.mjs --labels` on the synthetic corpus prints precision with a Wilson interval.

#### WP-18 — Learning-poisoning guards (F12)

- [x] Three reasons, each with a firing test. Both benign matrices emit none.

#### WP-19 — Long-horizon aggregates and the three blind-spot detectors (F3, B21)

- [x] First commit: `eval/evasion-holdout/` scenarios and their parameters. No detector code in that commit. Magnitudes: 2 new host:port pairs per hour for 30 h, a beacon every 300 s ± 45% for 6 h, and exfil at 0.85 × the slow-exfil hourly limit for 20 h. Seed `20261018`. Addresses are in `47.8.3.0/24`, not the published suite's `45.2.1.0/24`.
- [x] `horizons`, then `slow-scan`, `jitter-beacon`, `multi-horizon-exfil`, all shadow.
- [x] **Done when:** each detector fires (as `shadow-anomaly`) on its holdout scenario, emits nothing at medium or above on the all-tier benign matrix, has the standard four tests, and `eval/results/evasion.md` reports `eval/evasion/` results for the new rows as measured. Blind spots that remain stay listed as blind spots.

#### WP-20 — Graph and campaigns (F7, F6, graph rows of B21)

- [x] `graph` option and `graph()` API, then `graph-new-bridge`, `graph-role-change` (shadow), then `campaigns` and the `campaign` event.
- [x] Replay `kimwolf-lan-pivot.test.js`.
- [x] **Done when:** the replay yields one campaign as specified in F6, and `campaigns: false` leaves every existing test byte-identical.

#### WP-21 — Remaining B21 rows

- [x] `exploit-then-download`, `ssh-brute-then-session`, `cloud-storage-exfil` (plus `src/data/storage.json`), `nd-spoof`, `dhcpv6-rogue`, `wifi-deauth-flood`, `evil-twin`, `upnp-callstranger`, `matter-new-controller`. One commit each, shadow, standard four tests, one replay each.
- [x] `wifi` event and `upnp` / `matter` app protos (from F19) land in the commit of their first consumer.
- [x] **Done when:** `spec-coverage` is clean at core 1.0.0 and every B21 row except `peer-divergence-federated` (WP-25) has a file.

#### WP-22 — Rule language (F10)

- [x] Validator, compiler, `loadRules`, sequences, `baseline: true`, `examples/rules/`, oracle test against five built-ins, fuzz target `fuzz/rules.fuzz.js` (100,000 seeded inputs).
- [x] **Done when:** the oracle test passes, the fuzz run is clean, and a rule set at the 256-rule cap with 10,000 groups each stays inside a measured memory figure recorded in `docs/BENCHMARKS.md`.

#### WP-23 — Load shedding and incremental checkpoints (F13, F14)

- [x] `budget` with an injected clock. A test drives the fake clock over budget and asserts the shed order and that no hard rule is shed.
- [x] `checkpointDelta`, `applyDelta`, HMAC chain, and the F14 done-when.

#### WP-24 — Calibrated confidence, class suggestion, time zones, redaction (F5, F9, F22, F21)

- [ ] Four independent commits. Each option defaults off and leaves every existing test unchanged.
- [x] The eval harness prints results under both `calibratedConfidence` settings.

#### WP-25 — Sharding and federation (F15, `peer-divergence-federated`)

- [x] `createShardedEngine` with `inline` mode and the F15 done-when.
- [x] `exportSummary({ key, gatewayId })` and `importPeerSummaries(list, { verify })`. Summaries hold per-peer-group HMAC-tokenized families, port sets, an HLL of families and counts, and no device ids. Cap 1,000 summaries, staleness 7 days, signature required when `verify` is set.
- [x] `peer-divergence-federated` (shadow).

#### WP-26 — Packages: adapters, exporters, response hints, CLI (F16, F17, F19, F20)

- [ ] One package per commit at `0.1.0`, zero deps, fixtures, `UNVERIFIED` where written from documentation.
- [x] `pack-check` rule for `respond-nftables` (no `child_process`, no `worker_threads`).
- [x] **Done when:** every package passes `npm run gate`, and `hubvik replay` then `hubvik report` on the Kimwolf pivot replay produces an HTML file that matches its snapshot. The `ac4d8d3` gate exited 0, and that clone's Kimwolf HTML snapshot test passed. The "one package per commit" line above stays open.

### Work packages for spec 3.2 (WP-28 to WP-38)

Same rules as WP-0 to WP-26, plus 0.7. Under AUTOPILOT, each WP is one or more task cards; the cards' numbers must already be in this file. Without AUTOPILOT, one WP per session, then stop.

Gate for every WP in this group:

```
export PATH="$HOME/.nvm/versions/node/v24.21.0/bin:$PATH"
npm run gate && npm run demo
node scripts/spec-coverage.mjs
node scripts/autopilot/guard.mjs --verify-docs
node scripts/autopilot/guard.mjs --verify-no-logs
```

#### WP-28 — Re-gate the 0.9 tree (D15, D24). Blocks every other 3.2 WP.

- [x] Clean clone of local `main` into a temporary directory, `npm ci`, `npm run gate`, `npm run demo`. Not in the working tree, so untracked files cannot help it pass.
- [x] Record in `docs/BENCHMARKS.md` under "0.9 tree re-gate, <date>": the three bench lines (1,000-device, 7-day defaults, 7-day `shadow: true`), coverage, test count, pack sizes, and every fuzz count. Same table shape as "Alignment re-gate".
- [x] Compare each median and KB/device with "Alignment re-gate". A regression over 10% is listed with the module most likely responsible (from the WP-23 to WP-26 diff), not fixed in this WP.
- [x] Check D24: if the 7-day headroom (100 KB minus retained) is under 20 KB on either line, open Q-17 and stop.
- [x] If the gate fails, do not fix in this WP. Write each failure as a defect row D25+ in 0.6.2 with the failing command and first error, and stop.
- **Done when:** the gate exits 0 on the clean clone and the numbers are recorded, or the failures are recorded as defects.

#### WP-29 — Make the handoff docs true (D16)

- [x] `docs/handoff/02-ENGINE.md`: baseline section becomes version 3 (A6, D-16), with v2 and v1 import. Reject rule: version other than 1, 2, or 3. Prototype-traffic paragraph: bare `flush()` drains to the watermark (D-1), not `Date.now()`. Streaming-statistics paragraph: `multi-horizon-exfil` uses `p2.js` and `cusum.js`; the other detectors keep their own state.
- [x] `docs/handoff/03-DETECTORS.md`: retitle to the current version; replace the "Not implemented" list with "Shipped as Rel 0.9 shadow" and the same ten ids; keep "Also not built" (physical limits, payload size).
- [x] `docs/handoff/04-HOW-TO-ADD.md`: replace "Suggested next work" with a pointer to 0.6.3 of this file.
- [x] `RUN-STATUS.md` 2b: `HubvikError`. `PHASES.md` Phase 0: **append** a dated note saying the 2026-10-16 name check ran on `iotwarden` and the `hubvik` check is ADR 0001 (2026-10-20). Do not rewrite the original sentence beyond restoring the name that was checked that day.
- [x] `.autopilot/protected.json` `docs.staleNames` gains `iotwarden` (allowed in ADRs, DECISIONS, SPEC, and dated progress records) and the pre-rename error class name (allowed nowhere).
- **Done when:** `guard.mjs --verify-docs` is green, and a reader of `docs/handoff/` finds no statement the tree contradicts. List each changed line in the CHANGELOG under "Docs".

#### WP-30 — Provenance for every published number (D17)

- [x] `scripts/numbers-check.mjs`: every percentage, rate, or "per device-day" figure in `README.md`, `packages/*/README.md`, and `docs/handoff/*.md` must sit within three lines of a path under `eval/results/` that exists in the tree, and the figure must appear in that file. Exit non-zero otherwise. Add it to `npm run gate`.
- [x] For the IoT-23 figures: if `eval/results/iot23-malware/` and `eval/results/iot23-honeypot/` exist and contain the numbers, append the missing work-package record to `WORK-PACKAGES.md` (capture names, learning span, command, date, harness commit). If they do not exist, remove the numbers from every README and briefing and say "not yet evaluated".
- **Done when:** `numbers-check` is in the gate and green, and every remaining figure has a recorded run.

#### WP-31 — False-positive reduction loop (D18). Needs a person to run datasets.

This WP never tunes against `eval/evasion/` and never changes a default without approval. It produces evidence and proposals.

- [x] `eval/run.mjs --fp-breakdown` writes, per dataset, the FP count per detector, per device class (when known), per hour of day, and the top 10 `actual` strings per detector. Output `eval/results/<dataset>/fp-breakdown.json` and `.md`.
- [ ] For every default-on detector contributing more than 10% of benign FPs: the harness prints a proposal (proposals stay out of tracked files, 0.7 rule 5). The master writes the accepted ones into this file as a PROPOSED D-n mark rows under a new "Defaults shipped in 0.9 (FP pass)" table. Each proposal is one of: raise a threshold, require a second signal, move to `info`, default `enabled: false`, or move to shadow.
- [ ] Each approved proposal runs as a **canary** (F1) for 7 simulated days on the all-tier benign matrix and on the IoT-23 replay before the default changes. `stats().canary` must show the canary removes FPs without removing a labeled attack hit.
- [ ] `test/diff/golden.json` is never edited. A default change that moves the golden is a 0.9 → 0.10 decision for the person, recorded in DECISIONS.
- **Done when:** the IoT-23 medium FP rate is under 1 per benign device-day with its Wilson interval printed, or every remaining FP source has an approved disposition. The person decides which.

#### WP-32 — Shard equivalence (D19, F15)

- [x] `test/shard/equivalence.test.js`: `createShardedEngine({ shards: 4, inline: true })` against `createEngine` on the all-tier benign matrix (seeds 1–3, `shadow: true`) and every replay. Compare the anomaly multiset by `(fingerprint, ts, severity)` and `exportBaseline()` with `createdAt` fixed.
- [x] Expect differences on coordinator-owned state (T4, `fleet-wave`, campaigns, identity). Fix routing, not the test. A detector that cannot be equivalent by design is listed in the test with a one-line reason and in DECISIONS, and `createShardedEngine` throws when that detector is enabled.
- [x] Bench line: single engine vs 4 inline shards, 1,000 devices, in `docs/BENCHMARKS.md`.
- **Done when:** the equivalence test passes with no unexplained exemption. Worker threads stay off (Q-10).

#### WP-33 — Shadow detector memory (D20)

- [x] Re-run `bench/heap-one.js` with three baselines and three disabled runs for `multi-horizon-exfil`, on a 64-device sweep (fixed costs divided by more devices).
- [x] If the row is still over 3 KB/device, apply a representation fix that leaves its `exportState` byte-identical. If it is under 3 KB, record the number and keep 1.5d ticked with the new citation.
- **Done when:** `RUN-STATUS.md` 1.5d and BENCHMARKS agree, with the 64-device number.

#### WP-34 — Shadow-mode CPU budget (D21)

- [x] `node --cpu-prof` on the 7-day `shadow: true` watching line. Record the top 10 self-time functions in BENCHMARKS, as in WP-8.2.
- [x] Fix the top costs without changing any anomaly: typical causes are per-event allocation in a shadow `check`, a missing `meta.consumes` narrowing, or a per-event `ctx.horizon()` call. `test/diff` and the shadow non-interference relation must stay green.
- [ ] Add the `shadow: true` median to the bench gate at < 10 µs on x86. This is a new gate line; it needs a PROPOSED D-n mark and approval before it is enforced. Two gate benches are under 10 µs (7.92 µs on `2f75270`, 7.58 µs on `ac4d8d3`). The line is not in `bench/run.js`.
- **Done when:** the `shadow: true` median is under 10 µs on two consecutive gate runs, or the person decides to keep it ungated with the measured number.

#### WP-35 — Code quality to API-freeze standard (D22)

One task card per item; each item is added to `npm run gate` when it lands.

- [x] 2a. ESLint core rules as errors in `packages/*/src`. Under 10 justified `eslint-disable` lines, each with a reason comment.
- [x] 2b. `HubvikError extends Error` with a stable `code`. Every `throw` in `packages/core/src` uses it. `docs/ERRORS.md` lists every code with cause and fix. A test fails when a code in the source is missing from `ERRORS.md`, or the reverse.
- [x] 2d. Shared helpers for logic copied across three or more detectors, moved into `detectors/lib.js`. `test/diff` stays green.
- [x] 2e. Dead-code pass with a root dev dependency (`knip`). Remove only what `test/diff`, the metamorphic suite, and the public API snapshot show is unused.
- [x] 2g. Coverage ratchet to 95% lines and 85% branches. Do not exclude files to reach it. Working-tree `npm run coverage` on 2026-10-20: 368 tests, 0 failures, 97.39% lines, 85.38% branches, 96.54% functions. No file was excluded.
- [x] 2i. `scripts/no-dynamic.mjs`: no `child_process`, `eval`, `new Function`, or non-literal `require` in any packed file. `npm audit --omit=dev` reports 0.
- [x] 2j. `docs/QUALITY.md`: what each gate step checks, its threshold, and the command.
- [x] 8b. `test/types/`: a TypeScript file that exercises every public method and event in `index.d.ts`, checked with `tsc --noEmit`. A removed or renamed API fails it.
- **Done when:** every item is ticked in `RUN-STATUS.md` and in the gate.

#### WP-36 — Release readiness, files only (D23)

The agent writes files. A person creates the remote, the npm org, and the email address.

- [x] Every public `package.json`: `repository` (with `directory`), `bugs`, `homepage`, `license`, `engines.node >= 22`, `publishConfig.provenance: true`, `publishConfig.access: public` for scoped packages. The URLs are `https://github.com/kathanp/hubvik` (Q-15, D-38). `guard.mjs --release-check` treats a leftover `OWNER` placeholder as a blocker.
- [x] `packages/core/SECURITY.md`: disclosure email from Q-14, response time (acknowledge within 5 business days, marked PROPOSED until approved), supported versions table.
- [x] `.github/workflows/release.yml`: on a `v*` tag, `npm ci`, `npm run gate`, then `npm publish --provenance` for each changed public package, with `permissions: id-token: write, contents: read`. Actions pinned to commit SHAs, as in `ci.yml`.
- [x] 9a. `scripts/clean-clone.mjs`: clone to a temporary directory, `npm ci`, `npm run gate`. 9b. Pack each tarball, install it in a temporary project, and run `examples/01` under CJS and ESM.
- **Done when:** `guard.mjs --release-check --version 0.9.0` lists only the items a person owns (remote, org, 2FA, trademark, email if Q-14 is open).

#### WP-37 — Close 0.9.0

- [x] Tick C10 row 0.9 only for items with evidence; the Pi bench stays a person's row. The Met cell records the `ac4d8d3` gate and leaves the shadow-median gate and the Raspberry Pi 4 bench open.
- [ ] Bump core to `0.9.0`, `npm install --package-lock-only`, CHANGELOG `## 0.9.0`, gate again.
- [ ] Docs sync under AUTOPILOT Phase 8, then `--squash` to `release/0.9.0`. The person pushes, opens the PR, merges, and tags.
- **Done when:** `guard.mjs --verify-release --version 0.9.0` is green.

#### WP-38 — Toward 0.6 and 1.0 (person-gated, listed so nothing is forgotten)

- [ ] **Datasets (person):** CICIoT2023 and IoT-23 captures run through `eval/run.mjs`; results files committed; README numbers copied from them by `numbers-check` rules.
- [ ] **Raspberry Pi 4 bench (person):** `node --expose-gc bench/run.js` on a Pi 4, 4 GB, Node 24, both 7-day lines. Pasted into BENCHMARKS as measured. Never an x86 number in that row.
- [ ] **Pilot (person):** 30 days, at least one home and one building, `shadow: true`, `feedback()` labels exported weekly with `exportLabels()`. FP per device-day published from `eval/run.mjs --labels`.
- [x] **B21 promotions:** for each shadow row, the three conditions in 0.5. The agent prepares the evidence table; the person decides. Decision D-42: none promoted.
- [ ] **API freeze:** `index.d.ts` and the API snapshot (2f) frozen; any change after that needs a major bump. Not taken (D-43). The 0.6 gate and the pilot are still open.
- [ ] **Security review:** an external reviewer, with the fuzz targets, the threat model (baseline poisoning, checkpoint tampering, indicator injection), and `docs/ERRORS.md` as inputs.

### Work packages for spec 3.3 (WP-39 to WP-51)

Same rules as WP-28 to WP-38, plus 0.8. Group A and B work packages (WP-39 to WP-46) may start once WP-28 is green. Group C work packages (WP-47 to WP-51) may not start until C10 row 0.6 is ticked; an agent asked to start one earlier writes the request in `docs/QUESTIONS.md` and stops. Every number a WP needs is already in Part G or B22 as D-45 to D-84, or the CPU cap D-85. Those decisions are approved as starting values. Group C numbers stay gated on C10 row 0.6.

Gate for every WP in this group:

```
export PATH="$HOME/.nvm/versions/node/v24.21.0/bin:$PATH"
npm run gate && npm run demo
node scripts/spec-coverage.mjs
node scripts/autopilot/guard.mjs --verify-docs
node scripts/autopilot/guard.mjs --verify-no-logs
```

Every WP in this group also keeps `test/diff/` byte-identical with its option off, adds its option to `index.d.ts`, `docs/DEVELOPERS.md` and `test/types/`, adds its warning codes to `docs/ERRORS.md`, and records its memory and CPU on BENCHMARKS lines against the 0.8.2 budget.

#### WP-39 — Measurement first: sweeps and the adaptive adversary (G7, G8). Blocks WP-40 to WP-46.

- [x] `eval/run.mjs --sweep` and `--cost`, the `eval/.cache/` parsed-event cache, and the monotonicity flag.
- [x] `eval/adversary/` generator with the four goals, and `eval/results/adversary.md`.
- [ ] `eval/adversary-holdout/` parameters committed in their own commit, with a different seed and magnitudes, before any detector work that cites them.
- **Done when:** the G7 done-when holds and `adversary.md` lists each goal as reached or not reached, measured.

#### WP-40 — Context annotations (G3)

- [x] `annotate`, `removeAnnotation`, `annotations`, the never-affected list, `RELEARN_SUGGESTED`, `ANNOTATION_ABUSE`, caps with a test that hits each one, checkpoint support.
- [x] Simulator: every rich profile gets one host-declared `firmware-update` annotation around its 30 MB download.
- **Done when:** the G3 done-when holds and both benign matrices pass with and without annotations.

#### WP-41 — Likelihood-ratio fusion and the `alert` event (G1, G2, G14)

- [x] `scoring: 'lr'`, `src/data/lr.json` seed table, correlation control, `posterior` and `contributions`, `eval/fit-lr.mjs` writing proposals only.
- [x] `alerts: true`, `alert` event, re-alert hold, digest, `alertsOnly` in every exporter.
- [x] The G14 non-interference relation in the metamorphic suite.
- [x] `eval/results/fp-reduction.md`: IoT-23 (or the synthetic corpus, labeled synthetic, until a person runs the dataset) at the anomaly and alert levels, additive versus `'lr'`, with and without WP-40 annotations.
- **Done when:** the G1 and G2 done-whens hold and `fp-reduction.md` exists with both levels. If `'lr'` does not beat additive, that is recorded as measured, and the default stays additive.

#### WP-42 — Baseline drift monitor (G4)

- [x] Four daily series, Page–Hinkley from F2, `BASELINE_DRIFT`, `data.drift` on open incidents.
- **Done when:** the G4 done-when holds.

#### WP-43 — Tamper-evident audit log (G9)

- [x] Option `audit`, record format, hash chain with optional HMAC, eviction anchor, `auditLog`, `verifyAudit`, `AUDIT_BROKEN`, checkpoint and delta support, fuzz target `fuzz/audit.fuzz.js` (100,000 seeded inputs).
- **Done when:** the G9 done-when holds and the fuzz run is clean.

#### WP-44 — Asset criticality (G13)

- [x] `setDeviceCriticality`, per-level thresholds in G2, the `safety` response-hint rule, `went-silent` at `high` for `safety`.
- **Done when:** a test proves that criticality changes which incidents alert and changes nothing in the anomaly stream.

#### WP-45 — Attack-chain templates (G12)

- [x] `loadTemplates`, validation, compilation onto F10 sequences, `template-match`, `llrBonus`, shadow matches, `examples/templates/` with five templates, one replay per template, fuzz target `fuzz/templates.fuzz.js` (100,000 seeded inputs).
- **Done when:** the G12 done-when holds and the fuzz run is clean.

#### WP-46 — Peer-group suggestion (G0 MinHash, G10)

- [x] `minhash.js` with its accuracy test and fuzz target, then `peerSuggest`, LSH banding, union-find, `stats().peerSuggestions`, `PEER_GROUP_SUGGESTED`.
- **Done when:** the G10 done-when holds.

#### WP-47 — Bloom filter, half-space trees, and two B22 rows (G0, G5). Group C: needs C10 row 0.6.

- [x] `bloom.js` and `hstree.js` with their accuracy tests and fuzz targets.
- [x] Option `outlier`, per-class models, `model:outlier` baseline key, then `multivariate-outlier` (shadow).
- [x] `lan-first-seen-domain` (shadow) on two rotating Bloom filters.
- **Done when:** both rows have the standard four tests and zero `shadow-anomaly` at medium or above on the all-tier benign matrix, and the engine-wide model memory is on its BENCHMARKS line.

#### WP-48 — Behavior sequence model (G6). Group C.

- [x] Fixed 72-token vocabulary, transition counts, `model:sequence`, then `sequence-surprise` (shadow).
- **Done when:** the row has the standard four tests and a holdout replay of a staged attack that no single detector flags at medium.

#### WP-49 — First-packet flow shape (G11). Group C.

- [x] `flow.splt` validation, histograms, Jensen–Shannon comparison, `model:flow-shape`, then `flow-shape-change` (shadow). `hubvik doctor` reports when no event carries `splt`.
- **Done when:** the row has the standard four tests, and a replay where a camera's TLS client is swapped under ECH (no SNI change visible) fires it.

#### WP-50 — B22 link-layer, DNS and TLS rows. Group C.

- [ ] `dhcp-route-injection`, `wpad-hijack`, `ra-flood`, `karma-responder`, `dictionary-dga` (plus `src/data/words.json` once Q-23 is answered), `cname-cloak` (plus indicator type `tracker`), `ja4-churn`. One commit each, shadow, standard four tests, one replay each, ATT&CK ids added.
- [x] A2.1b fields land in the commit of their first consumer.
- **Done when:** `spec-coverage` is clean at core 1.1.0 for these rows.

#### WP-51 — B22 behavior, fleet, OT, application and integrity rows. Group C.

- [ ] `dormant-reactivation`, `firmware-size-divergence`, `stun-turn-relay`, `port-knock`, `bacnet-bbmd-write`, `modbus-unit-sweep`, `mqtt-retained-command`, `rtsp-new-viewer`, `suppression-abuse` (needs WP-43). One commit each, shadow, standard four tests, one replay each.
- **Done when:** `spec-coverage` is clean at core 1.1.0 and every B22 row has a file.

### Work packages for spec 3.4 (WP-52 to WP-58)

Same rules as WP-39 to WP-51, plus 0.9. WP-52 and WP-53 may start while C10 row 0.6 is open. On 2026-10-23 the human ordered WP-54 to WP-58 written while that gate and Q-26 stay open. The rows stay `shadow`, and D-112 and D-87 to D-94 stay `[PROPOSED]` until a person accepts them. A release commit still waits for the marks to be removed.

#### WP-52 — Alpha-investing alert gate (H1). Group A.

- [x] `src/engine/stats/alphainvest.js`, option `fdr`, `data.fdr`, `incident.fdrRaw`, checkpoint key `fdr`, the H1 done-when tests.
- [x] `index.d.ts`, `docs/DEVELOPERS.md`, `docs/ERRORS.md` for `CHECKPOINT_FDR_IS_INVALID`.
- **Done when:** the H1 done-when holds and `fdr: false` leaves `test/diff/` byte-identical.

#### WP-53 — Hawkes primitive (H2). Group A. No detector.

- [x] `src/engine/stats/hawkes.js` and the H2 tests. `graph-contagion` is the detector that imports it.
- **Done when:** the H2 done-when holds.

#### WP-54 — `graph-contagion` (B23). Group C: needs C10 row 0.6.

- [x] Shadow row on H2 and the F7 graph. Standard four tests, one replay, ATT&CK id, ≤ 2 KB per device.
- **Done when:** the row's file exists and `spec-coverage` accepts it at core 1.2.0.

#### WP-55 — `doh-bypass` (B23). Group C. Also needs Q-26.

- [x] Suffix list from H3, then the shadow row. Q-26 is still open. Standard four tests, one replay.
- **Done when:** Q-26 is answered and the row's file exists.

#### WP-56 — `spectral-beacon` (B23). Group C.

- [x] Shadow row. Standard four tests. A case where `new-beacon` and `jitter-beacon` stay silent and this row fires.
- **Done when:** the row's file exists.

#### WP-57 — `modbus-address-sweep` (B23). Group C.

- [x] Shadow row. Standard four tests, one replay. It stays silent on a unit-id sweep that fires `modbus-unit-sweep`.
- **Done when:** the row's file exists.

#### WP-58 — `mqtt-will-takeover` (B23). Group C.

- [x] Shadow row. Standard four tests, one replay. It stays silent on a retained publish that fires `mqtt-retained-command`.
- **Done when:** the row's file exists and every B23 row has a file.

### Work packages for spec 3.7 (WP-59)

#### WP-59 — B24 shadow rows. Group C.

- [x] `dispersed-flood`, `txt-channel`, `inbound-lateral`, `short-lived-cert`. Each is `mode: 'shadow'`. Standard tests: attack, one step outside the threshold, 14-day benign for every simulated class, cap, export and import. None fires during learning.
- [x] `tls.cert.notBefore` is stored when it is a finite number.
- **Done when:** `spec-coverage` lists the four rows at Rel 1.6 and core is `1.6.0`. D-102 to D-106 stay `[PROPOSED]` until a person accepts them.

### Work packages for spec 3.8 (WP-60)

#### WP-60 — B25 shadow rows. Group C.

- [x] `h2-fanout`, `onion-name`, `proxy-fanin`, `scatter-udp`. Each is `mode: 'shadow'`. Standard tests: attack, one step outside the threshold, 14-day benign for every simulated class, cap, export and import. None fires during learning.
- **Done when:** `spec-coverage` lists the four rows at Rel 2.0 and core is `2.0.1`. D-107 to D-110 stay `[PROPOSED]` until a person accepts them.

### Work packages for the 3.3.0–3.5.0 plan (WP-61 to WP-69)

WP-61 to WP-68 shipped in 3.3.0 and 3.4.0. WP-69 is 3.5.0, one item, J9 (D-154, D-156). It adds no detector row.

#### WP-61 — Detector freeze guard (J1).

- [ ] `scripts/autopilot/detector-freeze.json` lists every detector id that exists when it is first committed.
- [ ] `scripts/spec-coverage.mjs` and `guard.mjs --verify-spec` fail when a detector file is not in that list and C10 row 0.6 is unticked.
- [ ] The same checks fail when the list grows in a commit that does not tick C10 row 0.6.
- **Done when:** J1's done-when holds. No new detector file is added by this package.

#### WP-62 — Holdout evaluation and scorecard (J2).

- [ ] `eval/splits/iot23.json` is committed with `tune` and `holdout` lists, and `iot23-malware` is `tune`, before any scorecard code.
- [ ] `eval/run.mjs --split tune|holdout` runs that list. A holdout run refuses `--sweep`, `--cost`, and fit-lr.
- [ ] `eval/scorecard.mjs` writes `eval/results/scorecard.json` and `eval/results/scorecard.md` with the J2 fields. Suggestions do not edit defaults. Under 20 attack instances the report prints `n too small`.
- **Done when:** a scorecard is committed for every existing results file, and J2's done-when holds.

#### WP-63 — Option `profile` (J3).

- [ ] `profile` is `'all'` or `'core'`. Default `'all'` stays byte-identical. Any other value throws `PROFILE_IS_INVALID`.
- [ ] `'core'` is the live set in `packages/core/src/data/profiles/core.json`, built by `scripts/build-core-profile.mjs` under D-119. `detectors[id].enabled` wins. `stats().detectors` uses reason `"profile"`.
- **Done when:** J3's done-when holds. D-119 is approved (D-143).

#### WP-64 — `@hubvik/pilot` 0.1.0 (J4).

- [ ] Bin `hubvik-pilot` with `run`, `label`, `report`, and `export-labels`. No network call.
- [ ] `run` follows conntrack and dnsmasq logs, polls every 1000 ms D-120, handles rotation and partial lines, uses `reorderMs` 5000, `shadow` true, `alerts` true, calls `flush(now)` every 60 s D-121, writes `checkpointDelta` every 300 s D-122, writes a full checkpoint every 6 h and keeps 2 D-123, restores on start, keeps daily JSONL 35 days D-124, writes `status.json` every 60 s D-125, and exits cleanly on SIGTERM. Writes are atomic.
- [ ] `label` appends to an inbox. `run` applies it with `engine.feedback` every 60 s D-126. Caps: 1,000 inbox lines per minute D-127 and 100 MB of events per day D-128.
- [ ] `report` writes weekly markdown from those files, with a Wilson interval per detector and `n too small` under 10 labels D-129, plus anomalies per device-day. The README says UNVERIFIED and includes Raspberry Pi OS setup, OpenWrt setup, and a privacy note.
- **Done when:** J4's done-when holds. D-120 to D-129 are approved as starting values (D-148).

#### WP-65 — Device bench (J5).

- [ ] `bench/device.js` and `npm run bench:device` print one markdown block: host facts (`node`, platform, arch, CPU model, memory) and the three bench lines (1,000-device watching, 200-device 7-day, 200-device 7-day `shadow: true`).
- [ ] The script never writes `docs/BENCHMARKS.md`. On a non-ARM host it prints `This is not a Raspberry Pi measurement.`
- **Done when:** J5's done-when holds.

#### WP-66 — Detector families (J6).

- [x] Option `families` is `false` or `true`. Default `false`. With `false`, `test/diff/` stays byte-identical.
- [x] Membership is `src/data/families.json` D-130: `beacon`, `flood`, `dns-channel`, `proxy`, and `scan`, with the ids listed in J6.
- [x] With `families: true`, incident scoring and the alert path take the highest `severityWeight × confidence` per family per device per window. The anomaly stream is unchanged. Each anomaly gains `data.family` only while the option is on. Hard rules still always alert.
- **Done when:** on the all-tier benign matrix and every replay, incident and alert counts with `true` are less than or equal to the counts with `false`, and no replay loses its incident. D-130 is approved (D-144). Families stay opt-in until a pilot shows fewer alerts with no lost incident.

#### WP-67 — Explain coverage (J7).

- [x] `meta.explains` is true on every live detector. Each explain has `test`, `observed`, and `threshold` or `learned`.
- [x] Once 3.4.0 ships, `spec-coverage` fails when live explain coverage is below 100% D-131. That figure is a check target, not a detection rate.
- **Done when:** J7's done-when holds. Shadow detectors are not required to explain.

#### WP-68 — Operator advice (J8).

- [x] `src/data/advice.json` has one entry per live detector: `meaning`, `check` (at most 3 steps D-132), `benignCauses` (at most 3 D-133). Each string is at most 200 characters D-134. The file is at most 40 KB D-135 and stays inside the 200 KB `src/data` cap. No detection-rate claim.
- [x] `explain(id).advice` returns that entry. A test fails if a live detector has no entry. Shadow detectors may have none.
- **Done when:** J8's done-when holds. D-132 to D-135 are approved as starting values (D-148).

#### WP-69 — Coverage, self-test, lock readiness, and signed model packs (J9).

- [x] `engine.coverage(now)` returns `tiers`, `detectors`, `techniques`, and `summary` from state the engine already has. It does not detect.
- [x] `engine.selftest({ scenarios })` runs the scenarios from `src/data/selftest.json` on a throwaway engine with the same options and tiers. It does not touch the live engine and does not emit on it.
- [x] Caps: 16 scenarios D-136, 10,000 events per scenario D-137. Synthetic ids `__selftest-<n>` and documentation addresses `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` D-139.
- [x] `@hubvik/cli` prints the same text for `hubvik coverage <events.jsonl>` and `hubvik selftest`.
- [x] `stats().learningQuality[device].readiness` is `{ score, reasons, suggestLock }`. `score` is 0 or 100 (D-159). The engine never calls `lock()`.
- [x] `suggestLock` is true only under D-138: score ≥ 80, no open `SUSPICIOUS_LEARNING` reason, no hard-rule anomaly during learning, and the new-family rate in the last 48 h is ≤ 1 per day.
- [x] Warning `LOCK_SUGGESTED` once per device.
- [x] Option `modelPack` defaults to `false`. `loadModelPack(pack, { verify })` requires the A6 HMAC-SHA256 signature. `model` must be an existing class id. One pack per class; a second load replaces the first. The pack seeds only a host-classed device that has no detector state. It does not assign a class, call `lock()`, or change `learnMs`. No pack file is added under `src/data`. `fleet-baseline-poisoning` still reports a destination no local peer learned.
- **Done when:** a T0-only engine reports T1 and T2 scenarios as missing with `missingReason` naming the tier; an all-tier engine fires every scenario; `exportBaseline()` and the anomaly stream are byte-identical before and after `selftest`; on the benign matrix every device reaches `suggestLock` by day 7; every replay with an attack during learning keeps `suggestLock` false with a reason that names it. With `modelPack` false, `loadModelPack` changes nothing. A bad signature changes nothing. D-136, D-137, and D-139 are approved (D-145). D-138 is approved as a rule (D-146). The score is D-159. The model pack is D-156.

### Questions to put in `docs/QUESTIONS.md` before WP-60 starts

- [ ] **Q-30** Accept D-107 to D-110 as the starting values for the four B25 rows? Open. The tree uses them so the tests have one target. The rows stay shadow, and the 0.6 gate stays open.

### Questions to put in `docs/QUESTIONS.md` before WP-59 starts

- [ ] **Q-29** Accept D-102 to D-106 as the starting values for the four B24 rows and for `tls.cert.notBefore`? Open. The tree uses them so the tests have one target. The rows stay shadow, and the 0.6 gate stays open.

### Questions to put in `docs/QUESTIONS.md` before WP-52 starts

- [ ] **Q-26** Is the H3 DoH suffix list (`dns.google`, `dns.cloudflare.com`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`) acceptable as a fixed name list, not a feed? Open. Blocks only `doh-bypass`.
- [ ] **Q-27** H1 holds alerts when `fdr` is on and does not change detector thresholds. Accept D-112 and D-87 to D-89 as the starting wealth, weights, ring, and alert rule? Open. The tree already uses them so the tests have one target.
- [ ] **Q-28** H2 constants in D-90, and the B23 caps in D-91 to D-94: accept as starting values, with no B23 file until the 0.6 gate? Open.

### Questions to put in `docs/QUESTIONS.md` before WP-39 starts

- [x] **Q-20** Should the C6.3 gates be judged at the anomaly level (today) or the alert level (G2) once `alerts: true` exists? (Spec default: anomaly level until the 30-day pilot; alert-level numbers are published next to them.) Resolved 2026-10-21: anomaly level until the 30-day pilot.
- [x] **Q-21** Before fitted values exist, should `scoring: 'lr'` use the seed table that keeps today's ordering (D-48), or should `'lr'` be unavailable until fitted values are approved? (Spec default: seed table, option off by default.) Resolved 2026-10-21: seed table, option off by default.
- [x] **Q-22** Should `annotate()` require a signed caller (an HMAC key) because it can lower scores? (Spec default: no key; the never-affected list, the caps, `ANNOTATION_ABUSE` and the G9 audit log carry the risk.) Resolved 2026-10-21: no key.
- [ ] **Q-23** Source and license of `src/data/words.json` for `dictionary-dga`. (Spec default: a person picks a public-domain or permissively licensed English frequency list; the row waits until then.) Open. Blocks only `dictionary-dga`.
- [x] **Q-24** Should B22 be Rel 1.1 (after the 0.6 gate, before 1.0) or after 1.0? (Spec default: 1.1, shadow only, and only after C10 row 0.6 is ticked.) Resolved 2026-10-21: Rel 1.1, shadow only, after C10 row 0.6 is ticked.
- [x] **Q-25** The G2 digest folds non-critical alerts after 3 per device per day. A second, unrelated attack on a noisy device could wait until the day closes. Is that acceptable? (Spec default: yes, because critical and hard-rule alerts are never folded and the digest still arrives the same day.) Resolved 2026-10-21: yes.

### Questions to put in `docs/QUESTIONS.md` before WP-28 starts

- [ ] **Q-14** Disclosure email for `SECURITY.md`? (Same as open question 1.) Open. It does not stop the GitHub publish workflow. The npm website Approve button is not a Cursor step.
- [x] **Q-15** GitHub owner for the repository: personal (`kathanp/hubvik`) or an organization? `github.com/hubvik` is taken (ADR 0001). Resolved: personal `kathanp/hubvik` (D-38).
- [x] **Q-16** IoT-23 labels `Background` and `No Label`: benign or excluded? (Same as open question 3.) Blocks WP-31's FP rate, because it changes the benign denominator. Spec default: excluded from both numerator and denominator, and counted in a separate line. Resolved: excluded (D-39). The published rate was not re-run.
- [x] **Q-17** If WP-28 finds headroom under 20 KB, convert the two ratio rings to Welford (moves the golden, a person approves) or accept the cost? Not triggered. Headroom stayed above 20 KB.
- [x] **Q-18** Should the `shadow: true` median become a gate (WP-34)? Spec default: yes once it is under 10 µs twice. Resolved: yes after two runs; not enforced until a person approves the gate line (D-40). Gate benches: 7.92 µs on `2f75270`, 7.58 µs on `ac4d8d3`.
- [x] **Q-19** First publish: 0.9.0 as a `next` dist-tag (prototype status) or `latest`? Spec default: `next`, with the README status line unchanged, until 1.0. Resolved: `next` (D-41).

### Questions to put in `docs/QUESTIONS.md` before WP-11 starts

- [x] **Q-8** WP-9.9 removed `state.samples`. The acceptance test "idle-heavy learning period: volume threshold counts silent windows" asserts on that array. The behavior it protects still holds: the same scenario stays quiet at 2,100,000 bytes and fires at 5,000,000. May the assertion change from inspecting `state.samples` to asserting that behavior, plus `state.count` including the idle windows? (Spec default: no change until the human says yes.) Resolved: yes.
- [x] **Q-9** Should shadow anomalies reach exporters by default when a host subscribes to `anomaly` only? (Spec default: no. Hosts must subscribe to `shadow-anomaly` explicitly.) Resolved: no.
- [x] **Q-10** F15 sharding adds `worker_threads`. Is a multi-core gateway (Raspberry Pi 4 class) a target for 1.0, or should F15 wait until after 1.0? (Spec default: build `inline` mode in 0.9, ship workers only after the Pi 4 bench exists.) Resolved: inline only until a Pi 4 bench exists.
- [x] **Q-11** F16 response hints: is the `@hubvik/respond-nftables` package acceptable given the "the library never blocks" positioning, as long as it only renders text? (Spec default: yes, text only, default off.) Resolved: yes, text only, default off.
- [x] **Q-12** `matter-new-controller` depends on a host that can see Matter operational events. Does any target host have that today? If not, the row waits in 1.x instead of 0.8. (Spec default: keep at 0.8 in shadow; the detector stays inactive without `app` events with proto `matter`.) Resolved: stays at 0.8 in shadow.

### Questions to put in `docs/QUESTIONS.md` before WP-1 starts

- [x] **Q-1** WP-1 will move thresholds. Should a moved threshold bump core to 0.5.0 immediately or wait for WP-8? (Spec default: wait.)
- [x] **Q-2** Is `minLearnWindows: 500` the right production recommendation for low-traffic devices like plugs (a heartbeat every 30 s gives 1,440 active windows a day, so yes), and for printers that may be idle for days (likely no)? Per-class value instead?
- [x] **Q-3** When should the `reorderMs` default flip from 0 to 5000? Spec proposal: in 0.6, after WP-2 has run on real adapter output.
- [x] **Q-4** Should `proxy-sdk-traffic` on a `smart-tv` be `medium` (consent possible) or `high` (Kimwolf showed the LAN risk regardless of consent)? Spec default: medium plus the `lan-via-proxy` escalation path.

---

# Appendix B — Sources behind the threat and standards claims (checked 2026-10-17)

| Claim in this spec                                                                                                                                                                              | Source                                                                                                                                                                                                                                                                                                        |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Kimwolf spread to >2 M devices via residential proxy networks, mainly IPIDEA                                                                                                                    | https://krebsonsecurity.com/2026/01/kimwolf-botnet-lurking-in-corporate-govt-networks/ ; https://securityaffairs.com/?p=186559                                                                                                                                                                                |
| Aisuru, Kimwolf, JackSkid and Mossad infrastructure dismantled March 2026                                                                                                                       | https://krebsonsecurity.com/tag/rebecca-day/                                                                                                                                                                                                                                                                  |
| Aisuru shifted toward renting devices as proxies                                                                                                                                                | https://krebsonsecurity.com/tag/aisuru/                                                                                                                                                                                                                                                                       |
| Aisuru 31.4 Tbps peak (Dec 2025); fast C2 movement                                                                                                                                              | https://fastnetmon.com/2026/02/01/aisuru-botnet-sets-a-new-ddos-record-at-31-4-tbps/                                                                                                                                                                                                                          |
| ~33 % of DDoS traffic on AS1299 from Aisuru; average duration 8.9 min                                                                                                                           | https://www.lightreading.com/security/arelion-s-2026-ddos-report-shows-aisuru-botnet-responsible-for-nearly-one-third-of-ddos-attacks ; https://threatcluster.io/cluster/aisuru-botnet-drives-one-third-of-global-ddos-attacks-in-202-ff2470bd                                                                |
| NetNut / Popa botnet domains seized July 2026                                                                                                                                                   | https://krebsonsecurity.com/tag/ipidea/                                                                                                                                                                                                                                                                       |
| 2,058 of 6,038 webOS/Tizen apps carry proxy SDKs; 42.5 % / 26.9 %; Bright Data                                                                                                                  | https://www.helpnetsecurity.com/2026/06/23/tv-residential-proxy-sdk/ ; https://spur.us/blog/smart-tv-apps-residential-proxy-sdks                                                                                                                                                                              |
| SDK keeps running after the app closes; LG and Samsung restrictions                                                                                                                             | https://ppc.land/samsung-bans-proxy-sdks-as-a-quarter-of-tizen-apps-route-strangers-traffic/ ; https://krebsonsecurity.com/2026/07/lg-to-ban-residential-proxies-from-smart-tv-apps/                                                                                                                          |
| BADBOX 2.0 pre-installed on uncertified AOSP devices; >10 M per Google's complaint                                                                                                              | https://thehackernews.com/2025/07/google-sues-25-chinese-entities-over.html                                                                                                                                                                                                                                   |
| N-BaIoT is 115-feature records, not flows                                                                                                                                                       | https://ieee-dataport.org/documents/n-baiot ; https://huggingface.co/datasets/codymlewis/nbaiot                                                                                                                                                                                                               |
| CICIoT2023 publishes PCAP                                                                                                                                                                       | https://www.unb.ca/cic/datasets/iotdataset-2023.html                                                                                                                                                                                                                                                          |
| CIC IoT-DIAD 2024 published as extracted features                                                                                                                                               | https://unb.ca/cic/datasets/iot-diad-2024.html                                                                                                                                                                                                                                                                |
| CICIoMT2024 Wi-Fi/MQTT PCAP                                                                                                                                                                     | https://www.unb.ca/cic/datasets/iomt-dataset-2024.html                                                                                                                                                                                                                                                        |
| IEEE DataPort IoT network intrusion dataset, 42 PCAP incl. ARP spoofing                                                                                                                         | https://ieee-dataport.org/open-access/iot-network-intrusion-dataset                                                                                                                                                                                                                                           |
| OCSF Detection Finding 2004, type_uid 200401–200403                                                                                                                                             | https://docs.tenzir.com/reference/ocsf/1-4-0/classes/detection_finding                                                                                                                                                                                                                                        |
| Cisco XDR ingests OCSF 1.4.0; AWS Security Hub uses OCSF 1.6                                                                                                                                    | https://developer.cisco.com/docs/cisco-xdr/findings-intake-api-guide/ ; https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-ocsf.md                                                                                                                                                          |
| CRA Article 14 from 11 Sep 2026 via ENISA SRP; web forms at launch                                                                                                                              | https://digital-strategy.ec.europa.eu/en/policies/cra-reporting ; https://developer.espressif.com/blog/2026/09/esp32-cra-obligations-and-deadlines/                                                                                                                                                           |
| DHCP option 121 route injection decloaks VPN traffic (TunnelVision, CVE-2024-3661)                                                                                                              | https://nvd.nist.gov/vuln/detail/CVE-2024-3661 ; https://www.leviathansecurity.com/blog/tunnelvision                                                                                                                                                                                                          |
| WPAD name-collision and proxy hijack risk                                                                                                                                                       | US-CERT alert TA16-144A, "WPAD Name Collision Vulnerability" (2016)                                                                                                                                                                                                                                           |
| Karma / MANA rogue access points answer probes for any SSID                                                                                                                                     | D. White and I. de Villiers, "Manna from Heaven" (MANA), DEF CON 22, 2014                                                                                                                                                                                                                                     |
| Wordlist DGAs (Suppobox, Matsnu) evade character-level DGA tests                                                                                                                                | D. Plohmann et al., "A Comprehensive Measurement Study of Domain Generating Malware", USENIX Security 2016 (DGArchive)                                                                                                                                                                                        |
| Half-space trees for streaming anomaly detection                                                                                                                                                | S. C. Tan, K. M. Ting, T. F. Liu, "Fast Anomaly Detection for Streaming Data", IJCAI 2011                                                                                                                                                                                                                     |
| First-packet sizes and timing identify encrypted malware flows                                                                                                                                  | B. Anderson and D. McGrew, "Identifying Encrypted Malware Traffic with Contextual Flow Data", AISec 2016                                                                                                                                                                                                      |
| MinHash Jaccard estimation                                                                                                                                                                      | A. Broder, "On the Resemblance and Containment of Documents", 1997                                                                                                                                                                                                                                            |
| Bloom filters with two hash functions                                                                                                                                                           | A. Kirsch and M. Mitzenmacher, "Less Hashing, Same Performance: Building a Better Bloom Filter", ESA 2006                                                                                                                                                                                                     |
| MQTT retained messages are delivered to every new subscriber                                                                                                                                    | OASIS MQTT Version 3.1.1, section 3.3.1.3 (RETAIN)                                                                                                                                                                                                                                                            |
| BACnet BBMD broadcast distribution table and foreign-device registration                                                                                                                        | ASHRAE Standard 135, Annex J (BACnet/IP)                                                                                                                                                                                                                                                                      |
| Alpha-investing, the wealth rule in H1                                                                                                                                                          | D. P. Foster and R. A. Stine, "α-investing: a procedure for sequential control of expected false discoveries", Journal of the Royal Statistical Society B, 2008                                                                                                                                               |
| Hawkes intensity, the primitive in H2                                                                                                                                                           | A. G. Hawkes, "Spectra of some self-exciting and mutually exciting point processes", Biometrika, 1971                                                                                                                                                                                                         |
| DNS over HTTPS on port 443, which `resolver-bypass` does not read                                                                                                                               | RFC 8484, "DNS Queries over HTTPS (DoH)"                                                                                                                                                                                                                                                                      |
| MQTT will messages are published by the server when the session ends                                                                                                                            | OASIS MQTT Version 3.1.1, section 3.1.2.5 (Will Flag)                                                                                                                                                                                                                                                         |
| Spreading a flood so each destination stays under a per-host threshold                                                                                                                          | https://www.netscout.com/blog/asert/carpet-bombing . That page describes an inbound flood across a prefix. `dispersed-flood` reports the other side: one device sending one-way traffic to many public destinations, each under `egress-flood`                                                                |
| DNS as an application channel, including TXT                                                                                                                                                    | https://attack.mitre.org/techniques/T1071/004/                                                                                                                                                                                                                                                                |
| Lateral movement after a remote session                                                                                                                                                         | https://attack.mitre.org/techniques/T1021/                                                                                                                                                                                                                                                                    |
| Obtaining a digital certificate                                                                                                                                                                 | https://attack.mitre.org/techniques/T1588/004/                                                                                                                                                                                                                                                                |
| Kimwolf v7 HTTP/2 flood builds a browser-like client. `h2-fanout` counts destinations whose TLS ALPN includes `h2`. It does not use a JA4 list                                                  | https://unit42.paloaltonetworks.com/kimwolf-v7-botnet-malware/                                                                                                                                                                                                                                                |
| Kimwolf v7 falls back to a Tor v3 hidden service. `onion-name` reports a `.onion` name with no indicator feed                                                                                   | https://unit42.paloaltonetworks.com/kimwolf-v7-botnet-malware/                                                                                                                                                                                                                                                |
| Kimwolf v7 also sends UDP floods. `scatter-udp` is the band under `dispersed-flood`'s per-destination floor of 200 packets. The 20, 40, and 800 figures are D-110, not figures from that report | https://unit42.paloaltonetworks.com/kimwolf-v7-botnet-malware/                                                                                                                                                                                                                                                |
| Residential-proxy botnets got larger through 2026. `proxy-fanin` reports many new public clients on one device                                                                                  | https://www.nokia.com/blog/one-year-later-the-residential-proxy-botnet-problem-got-bigger-not-smaller/ ; https://csirt.ncc.gov.ng/index.php/resources/security-advisories/375-aisuru-botnet-shifts-from-ddos-to-residential-proxies-compromised-iot-devices-repurposed-as-large-scale-residential-proxy-pools |

The ten rows above were added on 2026-10-21 for spec 3.3. They were not re-fetched that day. A person checks each one before WP-47 starts.

Re-check these before each minor release. Threat facts age faster than code.

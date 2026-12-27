#!/usr/bin/env node
/**
 * Manual check of @hubvik/enforce against a real Linux kernel. Needs Docker.
 * It is not part of the gate.
 *
 * One container holds three network namespaces: a device, a router, and a fake
 * internet with two addresses. A scan goes through the real engine, the real
 * enforcer applies its scripts with `nft`, and ping says what still gets through.
 */
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { setTimeout as sleep } from 'node:timers/promises';

const require = createRequire(import.meta.url);
const { createEngine } = require('../packages/core/src/index.js');
const {
  createEnforcer,
  createFence,
  createGroups,
  checkGateway,
} = require('../enforce/src/index.js');

const NAME = 'hubvik-enforce-check';
const CAM = '02:00:00:00:00:10';
const PLUG = '02:00:00:00:00:11';
const ROUTER = '02:00:00:00:00:01';
const BAD = '203.0.113.5';
const GOOD = '203.0.113.6';

const SETUP = `
set -e
apk add --no-cache nftables iproute2 iputils >/dev/null
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
for n in cam plug wan; do ip netns add $n; done
ip link add br0 type bridge
ip link set br0 address ${ROUTER} up
ip addr add 192.168.50.1/24 dev br0
ip -6 addr add fd00:50::1/64 dev br0 nodad
for n in cam plug; do
  ip link add $n-r type veth peer name eth0 netns $n
  ip link set $n-r master br0 up
done
ip -n cam link set eth0 address ${CAM} up
ip -n cam addr add 192.168.50.10/24 dev eth0
ip -n cam -6 addr add fd00:50::10/64 dev eth0 nodad
ip -n plug link set eth0 address ${PLUG} up
ip -n plug addr add 192.168.50.11/24 dev eth0
ip link add wan-r type veth peer name eth0 netns wan
ip addr add 203.0.113.1/24 dev wan-r
ip -6 addr add 2001:db8::1/64 dev wan-r nodad
ip link set wan-r up
ip -n wan addr add ${BAD}/24 dev eth0
ip -n wan addr add ${GOOD}/24 dev eth0
ip -n wan -6 addr add 2001:db8::5/64 dev eth0 nodad
ip -n wan link set eth0 up
for n in cam plug; do ip -n $n route add default via 192.168.50.1; done
ip -n cam -6 route add default via fd00:50::1
ip -n wan route add default via 203.0.113.1
ip -n wan -6 route add default via 2001:db8::1
nft add table inet host_rules
nft add chain inet host_rules forward '{ type filter hook forward priority 0; policy accept; }'
`;

let failures = 0;

/**
 * @param {string[]} args
 * @param {string} [input]
 */
function docker(args, input) {
  return execFileSync('docker', args, {
    encoding: 'utf8',
    input,
    timeout: 120_000,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

/**
 * @param {string} label
 * @param {unknown} actual
 * @param {unknown} expected
 */
function check(label, actual, expected) {
  const ok = actual === expected;
  if (!ok) failures += 1;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}`);
}

/**
 * @param {string} from
 * @param {string} to
 * @returns {boolean}
 */
function reaches(from, to) {
  try {
    docker(['exec', NAME, 'ip', 'netns', 'exec', from, 'ping', '-c1', '-W1', to]);
    return true;
  } catch {
    return false;
  }
}

/** Feed a scan by the camera to a watching engine. */
function scan() {
  const engine = createEngine({ learnMs: 0, tiers: ['T0', 'T1'] });
  const rows = [];
  engine.on('anomaly', (row) => rows.push(row));
  const flow = (/** @type {number} */ ts, /** @type {string} */ dstIp) =>
    engine.feed({
      type: 'flow',
      device: CAM,
      ts,
      srcIp: '192.168.50.10',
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
  flow(1_000, '10.1.0.1');
  engine.lock(CAM);
  for (let i = 1; i <= 21; i += 1) flow(2_000 + i, `10.2.0.${i}`);
  return rows.find((row) => row.detector === 'horizontal-scan');
}

async function main() {
  docker(['run', '-d', '--rm', '--privileged', '--name', NAME, 'alpine:3.22', 'sleep', '600']);
  docker(['exec', '-i', NAME, 'sh'], SETUP);
  // IPv6 link-local addresses are tentative for a moment after link up.
  await sleep(3_000);

  const run = async (/** @type {string} */ script) => {
    docker(['exec', '-i', NAME, 'nft', '-f', '-'], script);
  };
  const protect = { macs: [ROUTER] };
  const enforcer = createEnforcer({ mode: 'approve', dryRun: false, run, protect });
  const by = 'check';

  check('before: camera reaches both addresses', reaches('cam', BAD) && reaches('cam', GOOD), true);
  check('before: camera reaches IPv6', reaches('cam', '2001:db8::5'), true);
  await enforcer.start();
  await enforcer.start();
  check('start() twice changes nothing', reaches('cam', BAD), true);

  const anomaly = scan();
  check('the engine reported the scan', Boolean(anomaly), true);
  const isolate = enforcer.consider(anomaly);
  check('a proposal alone blocks nothing', reaches('cam', BAD), true);
  await enforcer.approve(isolate.id, { by });
  check('isolated: camera is cut off on IPv4', reaches('cam', BAD) || reaches('cam', GOOD), false);
  check('isolated: camera is cut off on IPv6', reaches('cam', '2001:db8::5'), false);
  check('isolated: camera still reaches the router', reaches('cam', '192.168.50.1'), true);
  check('isolated: the plug still works', reaches('plug', BAD), true);
  await enforcer.undo(isolate.id, { by });
  check('undo: camera is back', reaches('cam', BAD), true);

  const indicator = (/** @type {string} */ value) => ({
    device: CAM,
    detector: 'threat-intel-match',
    data: { type: 'ip', value },
  });
  const pair = enforcer.consider(indicator(BAD));
  await enforcer.approve(pair.id, { by, ttlMs: 4_000 });
  check('pair: camera cannot reach the bad address', reaches('cam', BAD), false);
  check('pair: camera reaches the good address', reaches('cam', GOOD), true);
  check('pair: the plug reaches the bad address', reaches('plug', BAD), true);
  await sleep(4_500);
  check('the kernel ended the block with no command', reaches('cam', BAD), true);

  const six = enforcer.consider(indicator('2001:db8::5'));
  await enforcer.approve(six.id, { by });
  check('pair: IPv6 address is blocked', reaches('cam', '2001:db8::5'), false);
  const saved = enforcer.checkpoint();

  const second = createEnforcer({ mode: 'approve', dryRun: false, run, protect });
  second.restore(saved);
  await second.start();
  check('restart: the block is back', reaches('cam', '2001:db8::5'), false);

  // Undo after the kernel already dropped the element.
  docker(['exec', NAME, 'nft', 'flush', 'set', 'inet', 'hubvik_enforce', 'pair6']);
  await second.undo(six.id, { by });
  check('undo works when the kernel was first', reaches('cam', '2001:db8::5'), true);

  check('restart: the undone scan stays quiet', second.consider(anomaly), null);
  const flood = second.consider({ ...anomaly, detector: 'packet-flood' });
  await second.approve(flood.id, { by });
  check('isolated again', reaches('cam', GOOD), false);
  await second.stop({ by });
  check('stop: camera is back', reaches('cam', GOOD), true);
  await second.stop({ by });
  const tables = docker(['exec', NAME, 'nft', 'list', 'tables']);
  check('stop: our table is gone', tables.includes('hubvik_enforce'), false);
  check('stop: the host table is untouched', tables.includes('host_rules'), true);

  await automatic(run, anomaly);
}

/**
 * The same scan with no person in the loop.
 * @param {(script: string) => Promise<void>} run
 * @param {any} anomaly
 */
async function automatic(run, anomaly) {
  /** @type {any[]} */
  const notices = [];
  const options = {
    run,
    onNotify: (/** @type {any} */ notice) => void notices.push(notice),
    protect: { macs: [ROUTER], devices: ['alarm'] },
    autoSteps: [5_000, 12_000, 12_000],
  };
  const practice = createEnforcer(options);
  await practice.start();
  practice.consider(anomaly);
  await practice.settled();
  check('practice: the owner is told', notices[0]?.kind, 'blocked');
  check('practice: camera still works', reaches('cam', GOOD), true);

  notices.length = 0;
  const auto = createEnforcer({ ...options, dryRun: false });
  await auto.start();
  auto.consider({ ...anomaly, detector: 'new-destination' });
  auto.consider({ ...anomaly, device: 'alarm' });
  await auto.settled();
  check('auto: an unusual event blocks nothing', reaches('cam', GOOD), true);
  check('auto: a protected device only warns', notices[0]?.reason, 'protected');

  auto.consider(anomaly);
  await auto.settled();
  check('auto: blocked with no person', reaches('cam', GOOD), false);
  check('auto: the owner is told after', notices.at(-1)?.kind, 'blocked');
  check('auto: the plug still works', reaches('plug', GOOD), true);
  await sleep(5_500);
  auto.tick();
  check('auto: the block ended by itself', reaches('cam', GOOD), true);
  check('auto: the owner is told it ended', notices.at(-1)?.kind, 'ended');

  auto.consider(anomaly);
  await auto.settled();
  await sleep(6_000);
  check('auto: the second block is longer', reaches('cam', GOOD), false);
  const [again] = auto.active();
  await auto.undo(again.id, { by: 'check' });
  check('auto: undo brings the camera back', reaches('cam', GOOD), true);
  auto.consider(anomaly);
  await auto.settled();
  check('auto: an undone block is not repeated', reaches('cam', GOOD), true);
  await auto.stop({ by: 'check' });
  await engine(options);
}

/** @returns {number} how many of 200 fast pings came back */
function flood() {
  const command = 'ip netns exec cam ping -q -c200 -i0.005 -W1 203.0.113.6 || true';
  const text = docker(['exec', NAME, 'sh', '-c', command]);
  return Number(/(\d+)(?: packets)? received/.exec(text)?.[1]);
}

/**
 * Slowing down, the same network, allowed places, and new devices.
 * @param {any} options
 */
async function engine(options) {
  const by = 'check';
  check('before: a fast sender gets through', flood() > 190, true);
  const guard = createEnforcer({ ...options, dryRun: false, sameNetwork: true });
  await guard.start();
  guard.consider({ device: CAM, detector: 'fan-out' });
  await guard.settled();
  const count = flood();
  check(`slow: a fast sender is held back (${count} of 200)`, count > 20 && count < 110, true);
  check('slow: the device is still online', (await sleep(2_000), reaches('cam', GOOD)), true);
  check('same network: camera reaches the plug before', reaches('cam', '192.168.50.11'), true);
  guard.consider({ device: CAM, detector: 'horizontal-scan' });
  await guard.settled();
  check(
    'same network: a blocked camera cannot reach the plug',
    reaches('cam', '192.168.50.11'),
    false,
  );
  check('same network: the plug still works', reaches('plug', GOOD), true);
  await guard.stop({ by });
  check('same network: camera is back', reaches('cam', '192.168.50.11'), true);

  const fence = createFence({
    dryRun: false,
    run: options.run,
    protect: options.protect,
    newDevices: 'hold',
    known: [CAM],
    leaseMs: 60_000,
  });
  await fence.start();
  await fence.allowOnly(CAM, ['api.maker.example', '198.51.100.0/24', '198.51.100.7'], { by });
  check('fence: nothing is reachable before the name is known', reaches('cam', GOOD), false);
  const answers = [
    { type: 'A', value: GOOD },
    { type: 'AAAA', value: '2001:db8::5' },
  ];
  fence.observe({ type: 'dns', device: CAM, qname: 'api.maker.example', answers });
  await fence.settled();
  check('fence: the allowed name works', reaches('cam', GOOD), true);
  check('fence: the allowed name works on IPv6', reaches('cam', '2001:db8::5'), true);
  check('fence: another address is stopped', reaches('cam', BAD), false);
  check('fence: answers to a visitor still pass', reaches('wan', '192.168.50.10'), true);
  check('fence: the plug is not limited', reaches('plug', BAD), true);
  fence.observe({ type: 'flow', direction: 'out', device: PLUG, dstIp: BAD });
  await fence.settled();
  check('new device: it is held', reaches('plug', BAD), false);
  await fence.welcome(PLUG, { by });
  check('new device: it works after the owner says yes', reaches('plug', BAD), true);
  const rules = docker(['exec', NAME, 'nft', 'list', 'set', 'inet', 'hubvik_fence', 'fenced']);
  check('fence: the kernel ends the limit by itself', /timeout 1m expires/.test(rules), true);
  await fence.stop({ by });
  check('fence: camera is free after stop', reaches('cam', BAD), true);
  await readback(options);
  await apart(options);
}

/**
 * @param {string[]} args
 * @param {string} [input]
 */
const read = async (args, input) => docker(['exec', '-i', NAME, 'nft', ...args], input);

/**
 * Whether a TCP call to this port gets an answer. A small server listens there.
 * @param {string} from
 * @param {string} to
 * @param {number} port
 */
function calls(from, to, port) {
  try {
    const command = `echo | timeout 2 nc -w1 ${to} ${port}`;
    return docker(['exec', NAME, 'ip', 'netns', 'exec', from, 'sh', '-c', command]).includes('hi');
  } catch {
    return false;
  }
}

/**
 * @param {string} on
 * @param {number} port
 */
function serve(on, port) {
  const loop = `while true; do echo hi | nc -l -p ${port}; done`;
  docker(['exec', '-d', NAME, 'ip', 'netns', 'exec', on, 'sh', '-c', loop]);
}

/**
 * Reading the firewall back, packet counts, and repair mode.
 * @param {any} options
 */
async function readback(options) {
  const by = 'check';
  const report = await checkGateway({ read, sameNetwork: true });
  for (const row of report.checks) check(`gateway: ${row.name}`, row.ok, true);
  const tables = docker(['exec', NAME, 'nft', 'list', 'tables']);
  check('gateway: the check changed nothing', tables.includes('hubvik'), false);

  /** @type {any[]} */
  const notices = [];
  const guard = createEnforcer({
    ...options,
    read,
    dryRun: false,
    sameNetwork: true,
    autoSteps: [600_000, 600_000, 600_000],
    onNotify: (/** @type {any} */ row) => void notices.push(row),
  });
  await guard.start();
  guard.consider({ device: CAM, detector: 'horizontal-scan' });
  guard.consider({ device: CAM, detector: 'egress-flood', data: { dstIp: '2001:db8::5' } });
  guard.consider({ device: PLUG, detector: 'fan-out' });
  await guard.settled();
  check('check: the kernel holds what we expect', (await guard.verify()).repaired, false);
  flood();
  await guard.verify();
  const stopped = guard.active()[0].stopped;
  check(`proof: the block counted its packets (${stopped})`, stopped >= 200 && stopped < 260, true);

  docker(['exec', NAME, 'nft', 'flush', 'set', 'inet', 'hubvik_enforce', 'isolated']);
  check('check: someone removed the block', reaches('cam', GOOD), true);
  check('check: it is put back', (await guard.verify()).repaired, true);
  check('check: the camera is cut off again', reaches('cam', GOOD), false);
  check('check: the owner is told', notices.at(-1)?.kind, 'repaired');
  docker(['exec', NAME, 'nft', 'delete', 'table', 'inet', 'hubvik_enforce']);
  check('check: a whole table is put back', (await guard.verify()).repaired, true);
  docker(['exec', NAME, 'nft', 'flush', 'chain', 'inet', 'hubvik_enforce', 'forward']);
  check('check: missing rules are put back', (await guard.verify()).repaired, true);
  check('check: then all is well', (await guard.verify()).repaired, false);
  check('proof: the count goes on after a repair', guard.active()[0].stopped >= stopped, true);

  for (const port of [80, 23]) serve('wan', port);
  await sleep(500);
  const { id } = guard.active()[0];
  await guard.repair(id, { by, places: ['update.maker.example'] });
  check('repair: nothing opens before the name is known', calls('cam', GOOD, 80), false);
  const answers = [{ type: 'A', value: GOOD }];
  guard.observe({ type: 'dns', device: CAM, qname: 'update.maker.example', answers });
  await guard.settled();
  check('repair: the update server works', calls('cam', GOOD, 80), true);
  check('repair: another port stays shut', calls('cam', GOOD, 23), false);
  check('repair: another server stays shut', calls('cam', BAD, 80), false);
  check('repair: the kernel still matches', (await guard.verify()).repaired, false);
  await guard.endRepair(id, { by });
  check('repair: it can be closed', calls('cam', GOOD, 80), false);
  await guard.stop({ by });
  check('repair: camera is free after stop', calls('cam', GOOD, 23), true);
}

/**
 * Groups: the camera may not call the plug, but the plug may call the camera.
 * @param {any} options
 */
async function apart(options) {
  const by = 'check';
  for (const name of ['cam', 'plug']) serve(name, 8080);
  await sleep(500);
  check('groups: before, the camera reaches the plug', calls('cam', '192.168.50.11', 8080), true);
  const groups = createGroups({
    dryRun: false,
    sameNetwork: true,
    run: options.run,
    read,
    protect: { macs: [ROUTER] },
    groups: { cameras: { devices: [CAM], notTo: ['home'] }, home: { devices: [PLUG] } },
  });
  await groups.start();
  check('groups: the camera cannot call the plug', calls('cam', '192.168.50.11', 8080), false);
  check('groups: or ping it', reaches('cam', '192.168.50.11'), false);
  check('groups: the plug can call the camera', calls('plug', '192.168.50.10', 8080), true);
  check('groups: the plug can ping the camera', reaches('plug', '192.168.50.10'), true);
  check('groups: the camera still has internet', reaches('cam', GOOD), true);
  groups.observe({
    type: 'flow',
    direction: 'out',
    device: PLUG,
    srcIp: '192.168.50.11',
    dstIp: GOOD,
  });
  await groups.settled();
  check('groups: the kernel holds what we expect', (await groups.verify()).repaired, false);
  docker(['exec', NAME, 'nft', 'delete', 'table', 'bridge', 'hubvik_groups']);
  check('groups: a removed table is put back', (await groups.verify()).repaired, true);
  await groups.setGroup('home', { devices: [PLUG], notTo: ['cameras'] }, { by });
  check('groups: both ways apart, neither can call', calls('plug', '192.168.50.10', 8080), false);
  await groups.stop({ by });
  check('groups: all is open after stop', calls('cam', '192.168.50.11', 8080), true);
}

try {
  await main();
} finally {
  try {
    docker(['rm', '-f', NAME]);
  } catch {
    // The container never started.
  }
}
if (failures > 0) {
  console.error(`enforce-linux-check: FAIL (${failures})`);
  process.exit(1);
}
console.log('enforce-linux-check: ok');

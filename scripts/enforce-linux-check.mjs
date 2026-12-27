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
const { createEnforcer } = require('../packages/enforce/src/index.js');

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
  const enforcer = createEnforcer({ mode: 'approve', run, protect });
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

  const second = createEnforcer({ mode: 'approve', run, protect });
  second.restore(saved);
  await second.start();
  check('restart: the block is back', reaches('cam', '2001:db8::5'), false);

  // Undo after the kernel already dropped the element.
  docker(['exec', NAME, 'nft', 'flush', 'set', 'inet', 'hubvik_enforce', 'pair6']);
  await second.undo(six.id, { by });
  check('undo works when the kernel was first', reaches('cam', '2001:db8::5'), true);

  await second.approve(second.consider(anomaly).id, { by });
  check('isolated again', reaches('cam', GOOD), false);
  await second.stop({ by });
  check('stop: camera is back', reaches('cam', GOOD), true);
  await second.stop({ by });
  const tables = docker(['exec', NAME, 'nft', 'list', 'tables']);
  check('stop: our table is gone', tables.includes('hubvik_enforce'), false);
  check('stop: the host table is untouched', tables.includes('host_rules'), true);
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

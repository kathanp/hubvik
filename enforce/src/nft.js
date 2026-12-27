'use strict';

/**
 * nftables text for the enforcer. Every function returns a script for `nft -f -`,
 * which applies the whole script or none of it. Nothing here runs a command.
 *
 * All state lives in one table that belongs to this package, so no host rule is
 * edited. Every element carries a timeout that the kernel enforces, so a block
 * ends on time when this process has crashed.
 */

const TABLE = 'inet hubvik_enforce';
/** Traffic between two devices behind the same gateway passes a bridge, not the router. */
const BRIDGE = 'bridge hubvik_enforce';

/**
 * @typedef {{ action: string, mac: string, address: string | null, family: 'ipv4' | 'ipv6' | null }} Target
 * @typedef {{ sameNetwork: boolean, slowPerSecond: number }} Options
 */

/**
 * @param {Options} opts
 * @returns {string[]}
 */
function tables(opts) {
  return opts.sameNetwork ? [TABLE, BRIDGE] : [TABLE];
}

/**
 * Remove the tables, whether or not they exist.
 * @param {Options} opts
 * @returns {string}
 */
function teardownScript(opts) {
  return tables(opts)
    .map((table) => `add table ${table}\ndelete table ${table}\n`)
    .join('');
}

const SETS = `  set isolated {
    type ether_addr
    flags timeout
    counter
  }
  set pair4 {
    type ether_addr . ipv4_addr
    flags timeout
    counter
  }
  set pair6 {
    type ether_addr . ipv6_addr
    flags timeout
    counter
  }
  set repair4 {
    type ether_addr . ipv4_addr
    flags timeout
  }
  set repair6 {
    type ether_addr . ipv6_addr
    flags timeout
  }`;

/** The counter of each element says how many packets that one block stopped. */
const RULES = `    ether saddr . ip daddr @pair4 drop
    ether saddr . ip6 daddr @pair6 drop
    ether saddr . ip daddr @repair4 meta l4proto { tcp, udp } th dport { 80, 443 } accept
    ether saddr . ip6 daddr @repair6 meta l4proto { tcp, udp } th dport { 80, 443 } accept
    ether saddr @isolated drop`;
const RULE_COUNT = RULES.split('\n').length;

/**
 * Create clean tables, then add the given blocks with their remaining time.
 * @param {{ target: Target, seconds: number }[]} blocks
 * @param {Options} opts
 * @returns {string}
 */
function setupScript(blocks, opts) {
  const rate = opts.slowPerSecond;
  let script = `${teardownScript(opts)}table ${TABLE} {
${SETS}
  set slowed {
    type ether_addr
    flags timeout
  }
  set slow_meter {
    type ether_addr
    size 1024
    flags dynamic,timeout
    timeout 1m
  }
  chain forward {
    type filter hook forward priority -10; policy accept;
${RULES}
    ether saddr @slowed update @slow_meter { ether saddr limit rate over ${rate}/second burst ${rate * 2} packets } counter drop
  }
}
`;
  if (opts.sameNetwork) {
    script += `table ${BRIDGE} {
${SETS}
  chain forward {
    type filter hook forward priority -10; policy accept;
${RULES}
    ether daddr @isolated counter drop
  }
}
`;
  }
  return script + blocks.map((block) => addScript(block.target, block.seconds, opts)).join('');
}

/**
 * @param {Target} target
 * @param {number} seconds
 * @param {Options} opts
 * @returns {string}
 */
function addScript(target, seconds, opts) {
  return each(target, opts, (table, set, key) => [
    `add element ${table} ${set} { ${key} timeout ${seconds}s }`,
  ]);
}

/**
 * Remove one block. The kernel may already have expired it, and deleting a
 * missing element fails, so the element is added first in the same transaction.
 * @param {Target} target
 * @param {Options} opts
 * @returns {string}
 */
function removeScript(target, opts) {
  return each(target, opts, (table, set, key) => [
    `add element ${table} ${set} { ${key} timeout 1s }`,
    `delete element ${table} ${set} { ${key} }`,
  ]);
}

/**
 * @param {Target} target
 * @param {Options} opts
 * @param {(table: string, set: string, key: string) => string[]} lines
 * @returns {string}
 */
function each(target, opts, lines) {
  const { set, key } = element(target);
  // Slowing down applies to routed traffic only.
  const list = target.action === 'slow-device' ? [TABLE] : tables(opts);
  return `${list.flatMap((table) => lines(table, set, key)).join('\n')}\n`;
}

/**
 * @param {Target} target
 * @returns {{ set: string, key: string }}
 */
function element(target) {
  if (target.action === 'isolate-device') return { set: 'isolated', key: target.mac };
  if (target.action === 'slow-device') return { set: 'slowed', key: target.mac };
  return {
    set: target.family === 'ipv6' ? 'pair6' : 'pair4',
    key: `${target.mac} . ${target.address}`,
  };
}

/**
 * Let an isolated device reach these addresses, for web traffic only. Its other
 * blocks still win.
 * @param {string} mac
 * @param {string[]} addresses
 * @param {number} seconds
 * @param {Options} opts
 * @returns {string}
 */
function openScript(mac, addresses, seconds, opts) {
  return repairLines(mac, addresses, opts, (table, set, key) => [
    `add element ${table} ${set} { ${key} timeout ${seconds}s }`,
  ]);
}

/**
 * @param {string} mac
 * @param {string[]} addresses
 * @param {Options} opts
 * @returns {string}
 */
function closeScript(mac, addresses, opts) {
  return repairLines(mac, addresses, opts, (table, set, key) => [
    `add element ${table} ${set} { ${key} timeout 1s }`,
    `delete element ${table} ${set} { ${key} }`,
  ]);
}

/**
 * @param {string} mac
 * @param {string[]} addresses
 * @param {Options} opts
 * @param {(table: string, set: string, key: string) => string[]} lines
 * @returns {string}
 */
function repairLines(mac, addresses, opts, lines) {
  return tables(opts)
    .flatMap((table) =>
      addresses.flatMap((ip) =>
        lines(table, ip.includes(':') ? 'repair6' : 'repair4', `${mac} . ${ip}`),
      ),
    )
    .map((line) => `${line}\n`)
    .join('');
}

/**
 * The tables this package needs, with the number of rules in each.
 * @param {Options} opts
 * @returns {{ table: string, rules: number }[]}
 */
function expectedTables(opts) {
  return tables(opts).map((table) => ({ table, rules: RULE_COUNT + 1 }));
}

module.exports = {
  setupScript,
  teardownScript,
  addScript,
  removeScript,
  openScript,
  closeScript,
  expectedTables,
  element,
};

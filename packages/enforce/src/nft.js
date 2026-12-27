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

/**
 * @typedef {{ action: string, mac: string, address: string | null, family: 'ipv4' | 'ipv6' | null }} Target
 */

/**
 * Remove the table, whether or not it exists.
 * @returns {string}
 */
function teardownScript() {
  return `add table ${TABLE}\ndelete table ${TABLE}\n`;
}

/**
 * Create a clean table, then add the given blocks with their remaining time.
 * @param {{ target: Target, seconds: number }[]} blocks
 * @returns {string}
 */
function setupScript(blocks) {
  return (
    teardownScript() +
    `table ${TABLE} {
  set isolated {
    type ether_addr
    flags timeout
  }
  set pair4 {
    type ether_addr . ipv4_addr
    flags timeout
  }
  set pair6 {
    type ether_addr . ipv6_addr
    flags timeout
  }
  chain forward {
    type filter hook forward priority -10; policy accept;
    ether saddr @isolated counter drop
    ether saddr . ip daddr @pair4 counter drop
    ether saddr . ip6 daddr @pair6 counter drop
  }
}
` +
    blocks.map((block) => addScript(block.target, block.seconds)).join('')
  );
}

/**
 * @param {Target} target
 * @param {number} seconds
 * @returns {string}
 */
function addScript(target, seconds) {
  const { set, key } = element(target);
  return `add element ${TABLE} ${set} { ${key} timeout ${seconds}s }\n`;
}

/**
 * Remove one block. The kernel may already have expired it, and deleting a
 * missing element fails, so the element is added first in the same transaction.
 * @param {Target} target
 * @returns {string}
 */
function removeScript(target) {
  const { set, key } = element(target);
  return (
    `add element ${TABLE} ${set} { ${key} timeout 1s }\n` +
    `delete element ${TABLE} ${set} { ${key} }\n`
  );
}

/**
 * @param {Target} target
 * @returns {{ set: string, key: string }}
 */
function element(target) {
  if (target.action === 'isolate-device') return { set: 'isolated', key: target.mac };
  return {
    set: target.family === 'ipv6' ? 'pair6' : 'pair4',
    key: `${target.mac} . ${target.address}`,
  };
}

module.exports = { setupScript, teardownScript, addScript, removeScript };

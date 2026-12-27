'use strict';

/**
 * nftables text for the fence. The whole table is replaced in one transaction,
 * so there is never a moment with half a list. Every element carries a timeout.
 * Allowed places outlast the fence itself, so when this process dies the device
 * gets its full connection back instead of losing the places it may reach.
 */

const TABLE = 'inet hubvik_fence';

const RULES = `    ether saddr @held counter drop
    ether saddr @fenced ct direction reply accept
    ether saddr . ip daddr @allow4 accept
    ether saddr . ip6 daddr @allow6 accept
    ether saddr @fenced counter drop`;

/** Seconds that an allowed place outlasts the fence. */
const MARGIN = 120;

/**
 * @returns {string}
 */
function fenceTeardown() {
  return `add table ${TABLE}\ndelete table ${TABLE}\n`;
}

/**
 * @param {{ fenced: string[], held: string[], allow4: [string, string][], allow6: [string, string][] }} view
 * @param {number} seconds
 * @returns {string}
 */
function fenceScript(view, seconds) {
  const macs = (/** @type {string[]} */ list) => list.map((mac) => `${mac} timeout ${seconds}s`);
  const pairs = (/** @type {[string, string][]} */ list) =>
    list.map(([mac, place]) => `${mac} . ${place} timeout ${seconds + MARGIN}s`);
  return (
    fenceTeardown() +
    `table ${TABLE} {
  set fenced {
    type ether_addr
    flags timeout
  }
  set held {
    type ether_addr
    flags timeout
  }
  set allow4 {
    type ether_addr . ipv4_addr
    flags interval,timeout
  }
  set allow6 {
    type ether_addr . ipv6_addr
    flags interval,timeout
  }
  chain forward {
    type filter hook forward priority -9; policy accept;
${RULES}
  }
}
` +
    add('fenced', macs(view.fenced)) +
    add('held', macs(view.held)) +
    add('allow4', pairs(view.allow4)) +
    add('allow6', pairs(view.allow6))
  );
}

/**
 * @param {string} set
 * @param {string[]} rows
 * @returns {string}
 */
function add(set, rows) {
  if (rows.length === 0) return '';
  return `add element ${TABLE} ${set} { ${rows.join(', ')} }\n`;
}

/**
 * What the kernel must hold. Allowed places are not compared, because a missing
 * one makes a device more limited, not less, and the next renewal brings it back.
 * @param {{ fenced: string[], held: string[] }} view
 */
function fenceExpected(view) {
  const sets = { fenced: view.fenced, held: view.held };
  return [{ table: TABLE, rules: RULES.split('\n').length, sets }];
}

module.exports = { fenceScript, fenceTeardown, fenceExpected };

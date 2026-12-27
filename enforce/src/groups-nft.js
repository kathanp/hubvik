'use strict';

/**
 * nftables text for device groups. The tables are replaced whole, and every
 * element has a timeout, so the limits end when this process dies.
 *
 * A device may answer a device it cannot call. On routed traffic the kernel's
 * connection tracking knows what an answer is. Not every kernel has that for a
 * bridge, so there a TCP call is known by its first packet, and other traffic
 * passes for 2 minutes after the other side sent something.
 */

const TABLE = 'inet hubvik_groups';
const BRIDGE = 'bridge hubvik_groups';

const ROUTED_RULES = `    ct direction reply accept
    ether saddr . ip daddr @apart4 drop
    ether saddr . ip6 daddr @apart6 drop`;

const BRIDGE_RULES = `    ether type != { ip, ip6 } accept
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
    ether saddr . ether daddr @apart ether daddr . ether saddr @apart drop
    ether daddr . ether saddr @apart update @opened { ether daddr . ether saddr } accept
    ether saddr . ether daddr @apart tcp flags & (syn | ack) == syn drop
    ether saddr . ether daddr @opened accept
    ether saddr . ether daddr @apart drop`;

const count = (/** @type {string} */ rules) => rules.split('\n').length;

/**
 * @param {boolean} sameNetwork
 * @returns {string}
 */
function groupsTeardown(sameNetwork) {
  return (sameNetwork ? [TABLE, BRIDGE] : [TABLE])
    .map((table) => `add table ${table}\ndelete table ${table}\n`)
    .join('');
}

/**
 * @param {{ apart: string[], apart4: string[], apart6: string[] }} view
 * @param {number} seconds
 * @param {boolean} sameNetwork
 * @returns {string}
 */
function groupsScript(view, seconds, sameNetwork) {
  const add = (
    /** @type {string} */ table,
    /** @type {string} */ set,
    /** @type {string[]} */ keys,
  ) =>
    keys.length === 0
      ? ''
      : `add element ${table} ${set} { ${keys.map((key) => `${key} timeout ${seconds}s`).join(', ')} }\n`;
  let script = `${groupsTeardown(sameNetwork)}table ${TABLE} {
  set apart4 {
    type ether_addr . ipv4_addr
    flags timeout
  }
  set apart6 {
    type ether_addr . ipv6_addr
    flags timeout
  }
  chain forward {
    type filter hook forward priority -8; policy accept;
${ROUTED_RULES}
  }
}
`;
  script += add(TABLE, 'apart4', view.apart4) + add(TABLE, 'apart6', view.apart6);
  if (!sameNetwork) return script;
  return `${script}table ${BRIDGE} {
  set apart {
    type ether_addr . ether_addr
    flags timeout
  }
  set opened {
    type ether_addr . ether_addr
    size 4096
    flags dynamic,timeout
    timeout 2m
  }
  chain forward {
    type filter hook forward priority -8; policy accept;
${BRIDGE_RULES}
  }
}
${add(BRIDGE, 'apart', view.apart)}`;
}

/**
 * @param {{ apart: string[], apart4: string[], apart6: string[] }} view
 * @param {boolean} sameNetwork
 * @returns {{ table: string, rules: number, sets: Record<string, string[]> }[]}
 */
function groupsExpected(view, sameNetwork) {
  const routed = {
    table: TABLE,
    rules: count(ROUTED_RULES),
    sets: { apart4: view.apart4, apart6: view.apart6 },
  };
  if (!sameNetwork) return [routed];
  return [routed, { table: BRIDGE, rules: count(BRIDGE_RULES), sets: { apart: view.apart } }];
}

module.exports = { groupsScript, groupsTeardown, groupsExpected };

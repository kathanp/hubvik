'use strict';

const { EnforceError, callHost } = require('./util');

/**
 * @typedef {Map<string, { expires: number, packets: number }>} Elements
 * @typedef {{ hooked: boolean, rules: number, sets: Map<string, Elements> }} Table
 */

/**
 * Read `nft -j` output. The host runs the command.
 * @param {(args: string[], input?: string) => unknown} read
 * @param {string[]} args
 * @param {number} ms
 * @returns {Promise<any[]>}
 */
async function readJson(read, args, ms) {
  try {
    const text = await callHost((list) => read(list), ['-j', ...args], ms);
    const rows = JSON.parse(String(text)).nftables;
    if (!Array.isArray(rows)) throw new Error('nftables is missing');
    return rows;
  } catch (err) {
    throw new EnforceError('READ_FAILED', 'the firewall could not be read', err);
  }
}

/**
 * Read tables back from the kernel. A table that is not there is null.
 * @param {(args: string[], input?: string) => unknown} read
 * @param {string[]} names such as `inet hubvik_enforce`
 * @param {number} ms
 * @returns {Promise<(Table | null)[]>}
 */
async function readTables(read, names, ms) {
  // `nft list table` fails for a missing table, the same as for a broken nft.
  const list = await readJson(read, ['list', 'tables'], ms);
  /** @type {(Table | null)[]} */
  const out = [];
  for (const name of names) {
    const [family, table] = name.split(' ');
    const found = list.find((row) => row?.table?.family === family && row.table.name === table);
    if (!found) out.push(null);
    else out.push(parse(await readJson(read, ['list', 'table', family, table], ms)));
  }
  return out;
}

/**
 * @param {any[]} rows
 * @returns {Table}
 */
function parse(rows) {
  let hooked = false;
  let rules = 0;
  let asleep = false;
  /** @type {Map<string, Elements>} */
  const sets = new Map();
  for (const row of rows) {
    if (row?.table?.flags && [row.table.flags].flat().includes('dormant')) asleep = true;
    if (row?.chain?.name === 'forward') hooked = row.chain.hook === 'forward';
    if (row?.rule?.chain === 'forward') rules += 1;
    if (!row?.set) continue;
    /** @type {Elements} */
    const elements = new Map();
    for (const item of Array.isArray(row.set.elem) ? row.set.elem : []) {
      const elem = item?.elem ?? {};
      // A plain string also has a `concat`, its method.
      const value = Array.isArray(elem.val?.concat) ? elem.val.concat : [elem.val];
      const packets = Number(elem.counter?.packets) || 0;
      elements.set(value.join(' . '), { expires: Number(elem.expires) || 0, packets });
    }
    sets.set(String(row.set.name), elements);
  }
  return { hooked: hooked && !asleep, rules, sets };
}

/**
 * Whether the parts that never change are in place.
 * @param {Table | null} table
 * @param {number} rules
 * @returns {table is Table}
 */
function isWhole(table, rules) {
  return table !== null && table.hooked && table.rules === rules;
}

module.exports = { readJson, readTables, isWhole };

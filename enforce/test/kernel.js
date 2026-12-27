'use strict';

/**
 * A small stand-in for `nft`. It applies the scripts this package writes and
 * answers `nft -j list`, in the JSON shape that nftables 1.1.3 printed. The real
 * kernel is checked by scripts/enforce-linux-check.mjs.
 */
function createKernel() {
  /** @type {Map<string, { rules: number, sets: Map<string, Map<string, { timeout: number, packets: number }>> }>} */
  const tables = new Map();
  const box = {
    tables,
    broken: false,
    /** @type {string[][]} */
    reads: [],
    /** @param {string} script */
    run(script) {
      if (box.broken) throw new Error('nft exited 1');
      let table = '';
      let inChain = false;
      for (const line of script.split('\n').map((text) => text.trim())) {
        const drop = /^delete table (\w+ \w+)$/.exec(line);
        const open = /^table (\w+ \w+) \{$/.exec(line);
        const named = /^set (\w+) \{$/.exec(line);
        const change = /^(add|delete) element (\w+ \w+) (\w+) \{ (.*) \}$/.exec(line);
        if (drop) tables.delete(drop[1]);
        else if (open) {
          table = open[1];
          inChain = false;
          tables.set(table, { rules: 0, sets: new Map() });
        } else if (named) {
          tables.get(table)?.sets.set(named[1], new Map());
        } else if (line.startsWith('chain ')) inChain = true;
        else if (inChain && line !== '}' && !line.startsWith('type filter')) {
          /** @type {any} */ (tables.get(table)).rules += 1;
        } else if (line === '}') inChain = false;
        else if (change) {
          const elements = tables.get(change[2])?.sets.get(change[3]);
          if (!elements) throw new Error(`no set ${change[2]} ${change[3]}`);
          for (const item of change[4].split(', ')) {
            const [key, timeout] = item.split(' timeout ');
            if (change[1] === 'delete') elements.delete(key);
            else if (!elements.has(key)) {
              elements.set(key, { timeout: Number.parseInt(timeout, 10), packets: 0 });
            }
          }
        }
      }
    },
    /** @param {string[]} args */
    read(args) {
      box.reads.push(args);
      if (box.broken) throw new Error('nft exited 1');
      const [, , what, family, name] = args;
      if (what === 'tables') {
        const rows = [...tables.keys()].map((key) => {
          const [first, second] = key.split(' ');
          return { table: { family: first, name: second, handle: 1 } };
        });
        return JSON.stringify({ nftables: [{ metainfo: { version: '1.1.3' } }, ...rows] });
      }
      const table = tables.get(`${family} ${name}`);
      if (!table) throw new Error('No such file or directory');
      const sets = [...table.sets].map(([set, elements]) => ({
        set: {
          family,
          name: set,
          table: name,
          elem: [...elements].map(([key, item]) => ({
            elem: {
              val: key.includes(' . ') ? { concat: key.split(' . ') } : key,
              timeout: item.timeout,
              expires: item.timeout,
              counter: { packets: item.packets, bytes: item.packets * 60 },
            },
          })),
        },
      }));
      const rules = Array.from({ length: table.rules }, () => ({ rule: { chain: 'forward' } }));
      return JSON.stringify({
        nftables: [
          { metainfo: { version: '1.1.3' } },
          { table: { family, name } },
          { chain: { family, table: name, name: 'forward', hook: 'forward', policy: 'accept' } },
          ...sets,
          ...rules,
        ],
      });
    },
    /**
     * @param {string} table
     * @param {string} set
     */
    keys: (table, set) => [...(tables.get(table)?.sets.get(set)?.keys() || [])],
    /**
     * @param {string} table
     * @param {string} set
     * @param {string} key
     * @param {number} packets
     */
    count(table, set, key, packets) {
      const item = tables.get(table)?.sets.get(set)?.get(key);
      if (!item) throw new Error(`nothing at ${key}`);
      item.packets = packets;
    },
  };
  return box;
}

module.exports = { createKernel };

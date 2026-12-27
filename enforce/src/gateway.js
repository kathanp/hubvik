'use strict';

const { setupScript } = require('./nft');
const { fenceScript } = require('./fence-nft');
const { groupsScript } = require('./groups-nft');
const { readJson } = require('./readback');
const { bad, fn, callHost } = require('./util');

const TIMEOUT_MS = 10_000;

/**
 * Check that a gateway can block, before real blocking is turned on. It changes
 * nothing: `nft -c` only tests a script.
 * @param {{ read: (args: string[], input?: string) => Promise<string> | string, sameNetwork?: boolean }} opts
 * @returns {Promise<{ ok: boolean, checks: { name: string, ok: boolean, message: string }[] }>}
 */
async function checkGateway(opts) {
  if (!opts || typeof opts !== 'object') bad('options must be an object');
  const read = fn(opts.read, 'read', null);
  if (!read) bad('checkGateway needs read');
  const sameNetwork = opts.sameNetwork === true;
  /** @type {{ name: string, ok: boolean, message: string }[]} */
  const checks = [];
  /**
   * @param {string} name
   * @param {() => Promise<unknown>} work resolves to false when the check fails
   * @param {string} good
   * @param {string} wrong
   */
  const check = async (name, work, good, wrong) => {
    const ok = await work().then(
      (value) => value !== false,
      () => false,
    );
    checks.push({ name, ok, message: ok ? good : wrong });
  };
  const accepts = (/** @type {string} */ script) => () =>
    callHost(() => read(['-c', '-f', '-'], script), null, TIMEOUT_MS);
  const empty = { fenced: [], held: [], allow4: [], allow6: [] };

  await check(
    'nftables',
    () => readJson(read, ['list', 'tables'], TIMEOUT_MS),
    'The firewall can be read.',
    'The firewall cannot be read. Install nftables, and run this as a user that may change it.',
  );
  await check(
    'blocks',
    accepts(setupScript([], { sameNetwork: false, slowPerSecond: 20 })),
    'The firewall accepts blocks.',
    'The firewall refuses the block rules. Linux 5.7 and nftables 0.9.5 or newer are needed.',
  );
  await check(
    'limits',
    accepts(
      fenceScript(empty, 60) + groupsScript({ apart: [], apart4: [], apart6: [] }, 60, false),
    ),
    'The firewall accepts device limits and groups.',
    'The firewall refuses the rules for device limits and groups. Blocking can still work.',
  );
  if (sameNetwork) {
    await check(
      'same-network',
      accepts(
        setupScript([], { sameNetwork: true, slowPerSecond: 20 }) +
          groupsScript({ apart: [], apart4: [], apart6: [] }, 60, true),
      ),
      'The firewall accepts rules between devices on the same network.',
      'The firewall refuses rules between devices on the same network. Turn sameNetwork off.',
    );
  }
  await check(
    'offload',
    async () => {
      const rows = await readJson(read, ['list', 'flowtables'], TIMEOUT_MS);
      return !rows.some((row) => row && row.flowtable);
    },
    'No fast path skips the firewall.',
    'Flow offload is on, or could not be checked. Open connections can skip a block. Turn it off.',
  );
  return { ok: checks.every((row) => row.ok), checks };
}

module.exports = { checkGateway };

'use strict';

/** The first step for some attacks. */
const FIRST = Object.freeze({
  'brute-force-out':
    'Change the passwords of the devices it contacted. It was trying to guess them.',
  'proxy-relay': 'Look for an app or a box that shares your internet with others, and remove it.',
  'spam-relay': 'Change the email passwords that are stored on it.',
  'tor-or-proxy': 'Ask at home if someone uses an anonymous network on purpose.',
  'tftp-activity': 'Ask at home if someone is installing or updating a device now.',
});

const CUT_OFF = Object.freeze([
  'Unplug it if you do not need it now.',
  'Install the newest update from its maker. "Repair" on this page lets it reach only that.',
  'Change its password, also if you never set one.',
  'If the same block comes back after that, replace the device.',
]);
const ONE_ADDRESS = Object.freeze([
  'The rest of the device still works, so there is time to look.',
  'Install the newest update from its maker.',
  'If it happens again after that, unplug it.',
]);
const SLOWED = Object.freeze([
  'Check if an update, a backup, or a big download is running. Then all is well.',
  'If not, restart the device and look at its page again tomorrow.',
]);
const AFTER = Object.freeze([
  'Its block has ended, and it stays slow for a while in case the attack comes back.',
  'Use this time to update it and to change its password.',
]);

/**
 * What a person without network knowledge can do about one block. General advice, not
 * a diagnosis.
 * @param {{ action: string, detector: string, watch?: boolean }} row
 * @returns {string[]}
 */
function adviceFor(row) {
  if (row.watch) return [...AFTER];
  if (row.action === 'slow-device') return [...SLOWED];
  const first = Object.hasOwn(FIRST, row.detector)
    ? [/** @type {Record<string, string>} */ (FIRST)[row.detector]]
    : [];
  return [...first, ...(row.action === 'isolate-device' ? CUT_OFF : ONE_ADDRESS)];
}

module.exports = { adviceFor, FIRST };

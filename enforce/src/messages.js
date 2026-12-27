'use strict';

/** What the device was doing, for a reader who does not know networks. */
const DOING = Object.freeze({
  'brute-force-out': 'trying to guess passwords on other devices',
  'horizontal-scan': 'scanning for other devices to attack',
  'packet-flood': 'flooding the network with traffic',
  'proxy-relay': "passing other people's traffic through your network",
  'spam-relay': 'sending bulk email',
  'egress-flood': 'flooding one address with traffic',
  'coap-amplification': 'being used to flood someone else',
  'reflection-participation': 'being used to flood someone else',
  'tftp-activity': 'moving files over the internet with an unsafe method (TFTP)',
  'tor-or-proxy': 'connecting to an anonymous network',
  'threat-intel-match': 'contacting an address on your bad-address list',
  'fan-out': 'contacting many more places than usual',
  'volume-spike': 'sending much more data than usual',
});

/** Why nothing was blocked, and what the person can do. */
const WHY_NOT = Object.freeze({
  protected: 'It is on your protected list, so nothing was changed. Check it now.',
  'no-mac': 'Its hardware address is unknown, so the firewall cannot pick it out. Check it now.',
  'no-address': 'Only a name was seen, and the firewall needs an address. Check the device now.',
  'pending-full': 'Too many warnings are already waiting. Check your network now.',
  quiet: 'A person undid or rejected this block, so it is not blocked again today.',
  'not-automatic': 'This kind is not blocked automatically. Approve it to block it.',
  'not-started': 'Blocking is switched off. Turn it on, or check the device now.',
  paused: 'Automatic blocking is paused. Approve this one, or resume automatic blocking.',
  'too-many-active': 'The limit of blocks at one time was reached. Check your network now.',
  'too-many-per-hour': 'The hourly limit of automatic blocks was reached. Approve it to block it.',
  'run-failed': 'The firewall command failed. hubvik will try again. Check the gateway now.',
});

/**
 * @param {string} detector
 * @returns {string}
 */
function doing(detector) {
  return /** @type {Record<string, string>} */ (DOING)[detector] || detector;
}

/**
 * @param {number} ms
 * @returns {string}
 */
function duration(ms) {
  const minutes = Math.round(ms / 60_000);
  if (minutes < 1) return `${Math.round(ms / 1000)} seconds`;
  if (minutes < 60) return minutes === 1 ? '1 minute' : `${minutes} minutes`;
  const hours = Math.round(minutes / 60);
  return hours === 1 ? '1 hour' : `${hours} hours`;
}

/**
 * @param {string} name
 * @param {any} row
 * @param {number} ms
 * @param {{ again: boolean, kinds: number, touched: string[] }} why `touched` are names
 * @param {boolean} dryRun
 * @returns {string}
 */
function blockedText(name, row, ms, why, dryRun) {
  if (row.action === 'slow-device') {
    return (
      `${dryRun ? 'Practice, nothing was changed. Would have slowed down' : 'Slowed down'}: ` +
      `${name} was ${doing(row.detector)}. This may be harmless, so it ` +
      `${dryRun ? 'would still be' : 'is still'} online for these ${duration(ms)}.`
    );
  }
  const what = row.address
    ? `stopped from reaching ${row.address}`
    : 'cut off from the internet and other routed networks';
  return (
    `${dryRun ? 'Practice, nothing was changed. Would have blocked' : 'Blocked'}: ` +
    `${name} was ${doing(row.detector)}. It ${dryRun ? 'would be' : 'is'} ${what} ` +
    `for ${duration(ms)}.${why.again ? ' It happened again, so this block is longer.' : ''}` +
    `${why.kinds > 1 ? ` ${why.kinds} different attacks were seen, so this block is longer.` : ''}` +
    `${why.touched.length > 0 ? ` In the last hour it contacted ${listOf(why.touched)}. Check that too.` : ''}`
  );
}

/**
 * @param {string[]} names
 * @returns {string}
 */
function listOf(names) {
  const shown = names.slice(0, 3);
  const more = names.length - shown.length;
  if (more > 0) return `${shown.join(', ')} and ${more} more`;
  return shown.length === 1 ? shown[0] : `${shown.slice(0, -1).join(', ')} and ${shown.at(-1)}`;
}

/**
 * @param {string} name
 * @param {string} detector
 * @param {string} reason
 * @returns {string}
 */
function notBlockedText(name, detector, reason) {
  const why = /** @type {Record<string, string>} */ (WHY_NOT)[reason] || reason;
  return `NOT blocked: ${name} was ${doing(detector)}. ${why}`;
}

/**
 * @param {string} name
 * @param {any} row
 * @param {boolean} reportsAgain
 * @param {number} watchMs how long the device stays slow now, or 0
 * @param {boolean} dryRun
 * @returns {string}
 */
function endedText(name, row, reportsAgain, watchMs, dryRun) {
  if (dryRun) return `Practice, nothing was changed. The block on ${name} would have ended now.`;
  if (row.action === 'slow-device') return `Back to normal: ${name} has its full speed again.`;
  const proof = row.stopped > 0 ? ` It stopped at least ${packets(row.stopped)}.` : '';
  const what = row.address ? `${name} can reach ${row.address} again.` : `${name} is back online.`;
  if (watchMs > 0) {
    return `Block ended: ${what}${proof} It stays slow for ${duration(watchMs)} more, in case the attack comes back.`;
  }
  return reportsAgain
    ? `Block ended: ${what}${proof} If the attack comes back, the next block is longer.`
    : `Block ended: ${what}${proof} hubvik may not report this address a second time. Check the device now.`;
}

/**
 * @param {number} count
 * @returns {string}
 */
function packets(count) {
  return count === 1 ? '1 packet' : `${count.toLocaleString('en-US')} packets`;
}

/**
 * @param {number} devices
 * @returns {string}
 */
function pausedText(devices) {
  return (
    `Automatic blocking is paused: more than ${devices} devices looked like attackers at almost ` +
    'the same time. This is a large attack or a mistake. Current blocks stay until they end. ' +
    'Check your network now.'
  );
}

module.exports = { blockedText, notBlockedText, endedText, pausedText, duration };

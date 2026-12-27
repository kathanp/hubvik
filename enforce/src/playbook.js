'use strict';

/**
 * What each detector may lead to. Every id that can block is a live hard-rule
 * detector in core. No building-control detector is listed, so none of them can
 * cause a block.
 *
 * `action`: `isolate-device` when the device itself does the harm.
 * `block-destination` when one address is the problem. `slow-device` when the
 * behavior is suspicious but not certain, so a mistake does less harm.
 *
 * `firstStep`: which of the three automatic block lengths comes first. It follows
 * how soon the detector can report the same thing again, because a block that
 * ends before that would let an attack continue unseen.
 *   0: the detector reports again in the next window.
 *   1: the detector reports once per hour.
 *   2: the detector reports one address only once.
 *
 * `auto`: blocked with no person. `threat-intel-match` is false because no
 * measurement in this repository exercised it.
 */
const PLAYBOOK = Object.freeze({
  'brute-force-out': entry('isolate-device', 0, true),
  'horizontal-scan': entry('isolate-device', 0, true),
  'packet-flood': entry('isolate-device', 0, true),
  'proxy-relay': entry('isolate-device', 1, true),
  'spam-relay': entry('isolate-device', 1, true),
  'egress-flood': entry('block-destination', 0, true),
  'coap-amplification': entry('block-destination', 2, true),
  'reflection-participation': entry('block-destination', 2, true),
  'tftp-activity': entry('block-destination', 2, true),
  'tor-or-proxy': entry('block-destination', 2, true),
  'threat-intel-match': entry('block-destination', 2, false),
  'fan-out': entry('slow-device', 0, true),
  'volume-spike': entry('slow-device', 0, true),
});

/**
 * @param {'isolate-device' | 'block-destination' | 'slow-device'} action
 * @param {0 | 1 | 2} firstStep
 * @param {boolean} auto
 */
function entry(action, firstStep, auto) {
  return Object.freeze({ action, firstStep, auto });
}

/**
 * @param {unknown} detector
 * @returns {{ action: string, firstStep: number, auto: boolean } | null}
 */
function playFor(detector) {
  if (typeof detector !== 'string' || !Object.hasOwn(PLAYBOOK, detector)) return null;
  return /** @type {Record<string, any>} */ (PLAYBOOK)[detector];
}

/**
 * The address an anomaly blames, still unvalidated. Null when it has none.
 * @param {any} anomaly
 * @returns {string | null}
 */
function blamedAddress(anomaly) {
  const data = anomaly.data && typeof anomaly.data === 'object' ? anomaly.data : {};
  if (typeof data.dstIp === 'string') return data.dstIp;
  if (typeof data.value === 'string') return data.value;
  return null;
}

module.exports = { PLAYBOOK, playFor, blamedAddress };

'use strict';

/**
 * Which action each detector may propose. Every id here is a live hard-rule
 * detector in core. No building-control detector is listed, so no anomaly from
 * one can become a block.
 *
 * `isolate-device` is used when the device itself is the source of the harm.
 * `block-destination` is used when one address is the problem and the rest of
 * the device can keep working.
 */
const PLAYBOOK = Object.freeze({
  'brute-force-out': 'isolate-device',
  'coap-amplification': 'isolate-device',
  'horizontal-scan': 'isolate-device',
  'packet-flood': 'isolate-device',
  'proxy-relay': 'isolate-device',
  'reflection-participation': 'isolate-device',
  'spam-relay': 'isolate-device',
  'egress-flood': 'block-destination',
  'tftp-activity': 'block-destination',
  'threat-intel-match': 'block-destination',
  'tor-or-proxy': 'block-destination',
});

/**
 * @param {unknown} detector
 * @returns {'isolate-device' | 'block-destination' | null}
 */
function actionFor(detector) {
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

module.exports = { PLAYBOOK, actionFor, blamedAddress };

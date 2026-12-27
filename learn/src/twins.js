'use strict';

const { isIP } = require('node:net');

/** Two devices cannot say which one is odd. */
const MIN_DEVICES = 3;

/**
 * Find the one device of a kind that acts differently from all the others.
 *
 * Only names are compared, because the same service has many addresses. When more
 * than one device has something of its own, that is normal for this kind, for
 * example a name with a serial number in it, and nothing is reported.
 * @param {string} kind
 * @param {{ device: string, ready: boolean, places: string[], usualBytes: number }[]} devices
 * @param {{ amountFactor: number, minBytes: number }} limits
 * @returns {{ kind: string, device: string, why: 'places' | 'amount', places: string[], compared: number }[]}
 */
function oddOnes(kind, devices, limits) {
  const ready = devices.filter((row) => row.ready);
  if (ready.length < MIN_DEVICES) return [];
  /** @type {{ kind: string, device: string, why: 'places' | 'amount', places: string[], compared: number }[]} */
  const out = [];
  const compared = ready.length - 1;

  const own = ready.map((row) => ({
    device: row.device,
    places: row.places.filter(
      (place) =>
        isIP(place) === 0 && ready.every((other) => other === row || !other.places.includes(place)),
    ),
  }));
  const apart = own.filter((row) => row.places.length > 0);
  if (apart.length === 1) out.push({ kind, ...apart[0], why: 'places', compared });

  const [first, second] = [...ready].sort((a, b) => b.usualBytes - a.usualBytes);
  if (
    first.usualBytes >= limits.minBytes &&
    first.usualBytes > limits.amountFactor * second.usualBytes
  ) {
    out.push({ kind, device: first.device, why: 'amount', places: [], compared });
  }
  return out;
}

module.exports = { oddOnes };

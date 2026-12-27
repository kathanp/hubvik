'use strict';

const { normalizeMac, addRange } = require('./address');

const MAX_TEXT = 256;

/** An error with a stable `code`. */
class EnforceError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {unknown} [cause]
   */
  constructor(code, message, cause) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = 'EnforceError';
    this.code = code;
  }
}

/**
 * @param {string} message
 * @returns {never}
 */
function bad(message) {
  throw new EnforceError('OPTIONS_ARE_INVALID', message);
}

/**
 * @param {unknown} value
 * @param {string} name
 * @param {any} fallback
 * @returns {any}
 */
function fn(value, name, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'function') bad(`${name} must be a function`);
  return value;
}

/**
 * Positive whole numbers with a default each.
 * @param {any} opts
 * @param {Record<string, number>} defaults
 * @returns {Record<string, number>}
 */
function numbers(opts, defaults) {
  /** @type {Record<string, number>} */
  const out = {};
  for (const [name, fallback] of Object.entries(defaults)) {
    const value = opts[name] === undefined ? fallback : opts[name];
    if (!Number.isSafeInteger(value) || value < 1) bad(`${name} must be a positive integer`);
    out[name] = value;
  }
  return out;
}

/**
 * @param {unknown} value
 * @param {string} name
 * @returns {string[]}
 */
function strings(value, name) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    bad(`${name} must be an array of strings`);
  }
  return /** @type {string[]} */ (value);
}

/**
 * @param {any} protect
 * @param {import('node:net').BlockList} ranges receives `protect.addresses`
 * @param {boolean} dryRun
 * @returns {{ devices: Set<string>, macs: Set<string> }}
 */
function readProtect(protect, ranges, dryRun) {
  const input = protect === undefined ? {} : protect;
  if (!input || typeof input !== 'object') bad('protect must be an object');
  const devices = new Set(strings(input.devices, 'protect.devices'));
  /** @type {Set<string>} */
  const macs = new Set();
  for (const value of strings(input.macs, 'protect.macs')) {
    const mac = normalizeMac(value);
    if (!mac) return bad(`protect.macs has an invalid MAC: ${clip(value)}`);
    macs.add(mac);
  }
  for (const value of strings(input.addresses, 'protect.addresses')) {
    if (!addRange(ranges, value)) {
      bad(`protect.addresses has an invalid address: ${clip(value)}`);
    }
  }
  if (!dryRun && macs.size === 0) {
    bad('dryRun: false needs protect.macs with at least the gateway and upstream router');
  }
  return { devices, macs };
}

/**
 * @param {any} opts
 * @returns {string}
 */
function person(opts) {
  const by = opts && opts.by;
  if (!isPerson(by)) {
    throw new EnforceError('BY_IS_REQUIRED', 'by must name a person, 1 to 64 characters');
  }
  return by;
}

/**
 * @param {unknown} by
 * @returns {boolean}
 */
function isPerson(by) {
  return typeof by === 'string' && by.trim() !== '' && by.length <= 64;
}

/**
 * Set one key and drop the oldest when the map is full.
 * @param {Map<string, any>} map
 * @param {string} key
 * @param {any} value
 * @param {number} max
 * @returns {void}
 */
function remember(map, key, value, max) {
  map.delete(key);
  if (map.size >= max) map.delete(map.keys().next().value ?? '');
  map.set(key, value);
}

/**
 * Whole seconds, rounded down so the kernel never outlasts the stated end.
 * @param {number} ms
 */
function seconds(ms) {
  return Math.max(1, Math.floor(ms / 1000));
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function clip(value) {
  return value === undefined || value === null ? '' : String(value).slice(0, MAX_TEXT);
}

/**
 * A device name for messages. A broken lookup falls back to the id.
 * @param {(device: string) => unknown} nameOf
 * @param {string} device
 * @returns {string}
 */
function nameFor(nameOf, device) {
  let name;
  try {
    name = nameOf(device);
  } catch {
    // A broken name lookup must not stop a block or its message.
  }
  return clip(name || device);
}

/**
 * Call a host function that touches the system. A call that hangs counts as failed.
 * @param {(value: any) => unknown} run
 * @param {any} value
 * @param {number} ms
 * @returns {Promise<unknown>} what the function returned
 */
async function callHost(run, value, ms) {
  /** @type {NodeJS.Timeout | undefined} */
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`run took more than ${ms} ms`)), ms);
  });
  try {
    return await Promise.race([(async () => run(value))(), late]);
  } catch (err) {
    throw new EnforceError('RUN_FAILED', 'the run function failed', err);
  } finally {
    clearTimeout(timer);
  }
}

module.exports = {
  EnforceError,
  MAX_TEXT,
  bad,
  fn,
  numbers,
  strings,
  readProtect,
  person,
  isPerson,
  remember,
  seconds,
  clip,
  nameFor,
  callHost,
};

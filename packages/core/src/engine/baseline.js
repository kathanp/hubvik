'use strict';

const { HubvikError } = require('../errors');

const { createHmac, timingSafeEqual } = require('node:crypto');
const { assertSafeKeys } = require('./validate');
const { CLASSES } = require('./classes');
const { FORBIDDEN_KEYS } = require('./constants');

/**
 * @param {unknown} value
 * @returns {string}
 */
function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map((item) => canonical(item)).join(',')}]`;
  const record = /** @type {Record<string, unknown>} */ (value);
  const keys = Object.keys(record)
    .filter((key) => key !== 'sig')
    .sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`).join(',')}}`;
}

/**
 * @param {object} body
 * @param {string | Buffer} key
 */
function signBody(body, key) {
  const mac = createHmac('sha256', key).update(canonical(body)).digest('hex');
  return { ...body, sig: { alg: 'HMAC-SHA256', mac } };
}

/**
 * @param {any} raw
 * @param {string | Buffer | undefined} key
 */
function assertSignature(raw, key) {
  if (key == null) return;
  const mac = raw && raw.sig && raw.sig.mac;
  if (
    !raw ||
    !raw.sig ||
    raw.sig.alg !== 'HMAC-SHA256' ||
    typeof mac !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(mac)
  ) {
    throw new HubvikError('BASELINE_SIGNATURE_MISMATCH', 'baseline signature mismatch');
  }
  const expected = createHmac('sha256', key).update(canonical(raw)).digest('hex');
  const left = Buffer.from(expected, 'hex');
  const right = Buffer.from(mac, 'hex');
  if (left.length !== right.length || !timingSafeEqual(left, right)) {
    throw new HubvikError('BASELINE_SIGNATURE_MISMATCH', 'baseline signature mismatch');
  }
}

/**
 * @param {object} body
 * @param {{ createdAt: number, windowMs: number, pkg: string, sign?: string | Buffer }} meta
 */
function attachMeta(body, meta) {
  const signed = meta.sign == null ? body : signBody(body, meta.sign);
  return signed;
}

/**
 * Validate a whole baseline before any engine state changes.
 * @param {any} raw
 * @param {{ windowMs: number, registry: any[], caps: any, verify?: string | Buffer }} ctx
 * @returns {{ id: string, peerGroup: string | null, deviceClass: string | null, displayName: string | null, householdGroup: string | null, states: Map<string, object> }[]}
 */
function prepareImport(raw, ctx) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    throw new HubvikError('UNSUPPORTED_BASELINE', 'unsupported baseline');
  assertSafeKeys(raw, 'baseline');
  const modern = raw.version === 2 || raw.version === 3;
  if (raw.version !== 1 && !modern)
    throw new HubvikError('UNSUPPORTED_BASELINE', 'unsupported baseline');
  assertSignature(raw, ctx.verify);
  if (modern) {
    if (!raw.engine || raw.engine.windowMs !== ctx.windowMs)
      throw new HubvikError('WINDOWMS_MISMATCH', 'windowMs mismatch');
  }
  if (!raw.devices || typeof raw.devices !== 'object' || Array.isArray(raw.devices)) {
    throw new HubvikError('BASELINE_DEVICES_ARE_INVALID', 'baseline devices are invalid');
  }
  assertSafeKeys(raw.devices, 'devices');
  const byId = new Map(ctx.registry.map((det) => [det.id, det]));
  /** @type {{ id: string, peerGroup: string | null, deviceClass: string | null, displayName: string | null, householdGroup: string | null, states: Map<string, object> }[]} */
  const prepared = [];
  for (const id of Object.keys(raw.devices)) {
    if (FORBIDDEN_KEYS.has(id) || id.length === 0 || id.length > ctx.caps.maxString) {
      throw new HubvikError('STRING_TOO_LONG', 'string too long');
    }
    const record = raw.devices[id];
    if (!record || typeof record !== 'object' || Array.isArray(record)) {
      throw new HubvikError('BASELINE_DEVICE_IS_INVALID', 'baseline device is invalid');
    }
    assertSafeKeys(record, id);
    const blocks = raw.version === 1 ? upgradeV1(record) : record.detectors;
    if (!blocks || typeof blocks !== 'object' || Array.isArray(blocks)) {
      throw new HubvikError('BASELINE_DETECTORS_ARE_INVALID', 'baseline detectors are invalid');
    }
    assertSafeKeys(blocks, `${id}.detectors`);
    /** @type {Map<string, object>} */
    const states = new Map();
    for (const detId of Object.keys(blocks)) {
      const det = byId.get(detId);
      if (!det) throw new HubvikError('UNKNOWN_DETECTOR', `unknown detector ${detId}`);
      const block = blocks[detId];
      if (!block || typeof block !== 'object' || block.v !== det.version) {
        throw new HubvikError(
          'DETECTOR_STATE_VERSION_MISMATCH_FOR',
          `detector state version mismatch for ${detId}`,
        );
      }
      assertSafeKeys(block, detId);
      const dev = det.createState(ctx.caps);
      det.importState(dev, block.state, ctx.caps);
      states.set(detId, dev);
    }
    let peerGroup = null;
    if (modern && record.peerGroup != null) {
      if (typeof record.peerGroup !== 'string' || record.peerGroup.length > ctx.caps.maxString) {
        throw new HubvikError('STRING_TOO_LONG', 'string too long');
      }
      peerGroup = record.peerGroup;
    }
    let deviceClass = null;
    if (modern && record.deviceClass != null) {
      if (typeof record.deviceClass !== 'string' || !CLASSES[record.deviceClass]) {
        throw new HubvikError('DEVICE_CLASS_IS_INVALID', 'device class is invalid');
      }
      deviceClass = record.deviceClass;
    }
    let displayName = null;
    if (modern && record.displayName != null) {
      if (
        typeof record.displayName !== 'string' ||
        record.displayName.length === 0 ||
        record.displayName.length > ctx.caps.maxString ||
        FORBIDDEN_KEYS.has(record.displayName)
      ) {
        throw new HubvikError('DISPLAY_NAME_IS_INVALID', 'display name is invalid');
      }
      displayName = record.displayName;
    }
    let householdGroup = null;
    if (modern && record.householdGroup != null) {
      if (
        typeof record.householdGroup !== 'string' ||
        record.householdGroup.length === 0 ||
        record.householdGroup.length > ctx.caps.maxString ||
        FORBIDDEN_KEYS.has(record.householdGroup)
      ) {
        throw new HubvikError('HOUSEHOLD_GROUP_IS_INVALID', 'household group is invalid');
      }
      householdGroup = record.householdGroup;
    }
    prepared.push({ id, peerGroup, deviceClass, displayName, householdGroup, states });
  }
  return prepared;
}

/**
 * Prototype version-1 device record becomes version-2 detector blocks.
 * @param {any} record
 */
function upgradeV1(record) {
  return {
    'new-destination': { v: 1, state: { dsts: record.dsts ?? [], alerted: [] } },
    'fan-out': { v: 1, state: { samples: record.winFanout ?? [] } },
    'volume-spike': { v: 1, state: { samples: record.winBytes ?? [] } },
    'wrong-time': { v: 1, state: { hours: record.hours ?? [], seen: [] } },
  };
}

module.exports = { canonical, attachMeta, prepareImport };

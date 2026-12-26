// @ts-nocheck
'use strict';

const { createHmac, timingSafeEqual } = require('node:crypto');
const { HubvikError } = require('../errors');
const { FORBIDDEN_KEYS } = require('./constants');
const { assertSafeKeys } = require('./validate');
const { canonical } = require('./baseline');
const { houseOf, attentionOf, changesOf } = require('./house');

const RATE_KEYS = new Set(['detectionRate', 'detection-rate', 'detection_rate']);
const KINDS = new Set(['device-seen', 'incident-opened', 'wave-started']);

function badTime(value) {
  return typeof value !== 'number' || !Number.isFinite(value);
}

function badDevice(id) {
  return typeof id !== 'string' || id.length === 0 || FORBIDDEN_KEYS.has(id);
}

function listCap(engine) {
  const cap = engine && engine.opts ? engine.opts.explainCap : null;
  return typeof cap === 'number' && cap >= 0 ? cap : 1000;
}

function householdCap(engine) {
  if (engine && engine.opts && typeof engine.opts.householdCap === 'number') {
    return engine.opts.householdCap;
  }
  return listCap(engine);
}

function maxString(engine) {
  const value = engine && engine.opts ? engine.opts.maxString : null;
  return typeof value === 'number' ? value : 255;
}

function clock(engine) {
  if (typeof engine.watermark === 'number') return engine.watermark;
  let max = 0;
  if (Array.isArray(engine.engines)) {
    for (const shard of engine.engines) {
      if (typeof shard.watermark === 'number' && shard.watermark > max) max = shard.watermark;
    }
  }
  return max;
}

function eachEngine(engine, visit) {
  if (engine.devices && typeof engine.devices.get === 'function') visit(engine);
  if (Array.isArray(engine.engines)) {
    for (const shard of engine.engines) visit(shard);
  }
}

function findDevice(engine, id) {
  let found = null;
  eachEngine(engine, (owner) => {
    if (found || !owner.devices) return;
    const device = owner.devices.get(id);
    if (device) found = { owner, device };
  });
  return found;
}

function findIncident(engine, id) {
  let found = null;
  eachEngine(engine, (owner) => {
    if (found || !owner.devices) return;
    for (const device of owner.devices.values()) {
      if (device.incident && device.incident.id === id)
        found = { owner, device, incident: device.incident };
    }
  });
  return found;
}

function bookOf(engine) {
  if (!engine._household) {
    engine._household = { events: [], acks: [], mark: null, waves: Object.create(null) };
  }
  return engine._household;
}

function booksOf(engine) {
  /** @type {any[]} */
  const books = [];
  eachEngine(engine, (owner) => books.push(bookOf(owner)));
  return books;
}

function acksOf(engine) {
  const set = new Set();
  for (const book of booksOf(engine)) {
    for (const id of book.acks) set.add(id);
  }
  return set;
}

function markOf(engine) {
  if (engine._household && typeof engine._household.mark === 'number')
    return engine._household.mark;
  if (Array.isArray(engine.engines)) {
    for (const shard of engine.engines) {
      if (shard._household && typeof shard._household.mark === 'number')
        return shard._household.mark;
    }
  }
  return null;
}

function eventsOf(engine) {
  /** @type {any[]} */
  const rows = [];
  for (const book of booksOf(engine)) rows.push(...book.events);
  rows.sort((a, b) => a.ts - b.ts || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));
  return rows;
}

function pushEvent(engine, row) {
  const book = bookOf(engine);
  book.events.push(row);
  const cap = householdCap(engine);
  while (book.events.length > cap) book.events.shift();
}

function noteSeen(engine, device, ts) {
  pushEvent(engine, { ts, kind: 'device-seen', device: device.id });
}

function noteIncidentOpened(engine, incident) {
  pushEvent(engine, {
    ts: incident.firstTs,
    kind: 'incident-opened',
    device: incident.device,
    incident: incident.id,
  });
}

function noteWave(engine, anomaly) {
  if (!anomaly || typeof anomaly.detector !== 'string' || typeof anomaly.device !== 'string')
    return;
  const book = bookOf(engine);
  let devices = book.waves[anomaly.detector];
  if (!Array.isArray(devices)) {
    devices = [];
    book.waves[anomaly.detector] = devices;
  }
  if (devices.includes(anomaly.device)) return;
  devices.push(anomaly.device);
  if (devices.length === 3) {
    pushEvent(engine, {
      ts: anomaly.ts,
      kind: 'wave-started',
      device: String(anomaly.device),
      detector: anomaly.detector,
    });
  }
}

function labelOf(value, engine, code, message) {
  if (value == null) return null;
  if (typeof value !== 'string' || value.length === 0 || value.length > maxString(engine)) {
    throw new HubvikError(code, message);
  }
  if (FORBIDDEN_KEYS.has(value)) throw new HubvikError(code, message);
  return value;
}

function ensureDevice(engine, deviceId) {
  if (badDevice(deviceId) || deviceId.length > maxString(engine)) {
    throw new HubvikError('DEVICE_ID_IS_INVALID', 'device id is invalid');
  }
  let device = engine.devices.get(deviceId);
  if (!device) {
    if (engine.devices.size >= engine.opts.maxDevices) {
      engine._warn('STATE_CAP', 'device cap reached', deviceId);
      return null;
    }
    device = engine._blank(deviceId);
    engine.devices.set(deviceId, device);
  }
  return device;
}

function setDisplayNameOf(engine, deviceId, name) {
  const label = labelOf(name, engine, 'DISPLAY_NAME_IS_INVALID', 'display name is invalid');
  if (Array.isArray(engine.engines)) {
    engine._shardEngine(deviceId).setDisplayName(deviceId, name);
    return;
  }
  const device = ensureDevice(engine, deviceId);
  if (!device) return;
  device.displayName = label;
}

function setHouseholdGroupOf(engine, deviceId, group) {
  const label = labelOf(group, engine, 'HOUSEHOLD_GROUP_IS_INVALID', 'household group is invalid');
  if (Array.isArray(engine.engines)) {
    engine._shardEngine(deviceId).setHouseholdGroup(deviceId, group);
    return;
  }
  const device = ensureDevice(engine, deviceId);
  if (!device) return;
  device.householdGroup = label;
}

function acknowledgeOf(engine, incidentId) {
  if (typeof incidentId !== 'string' || incidentId.length === 0 || FORBIDDEN_KEYS.has(incidentId)) {
    throw new HubvikError('ACKNOWLEDGE_INCIDENT_IS_INVALID', 'acknowledge incident is invalid');
  }
  const found = findIncident(engine, incidentId);
  if (!found) {
    throw new HubvikError('ACKNOWLEDGE_INCIDENT_IS_INVALID', 'acknowledge incident is invalid');
  }
  const book = bookOf(found.owner);
  if (!book.acks.includes(incidentId)) book.acks.push(incidentId);
  const cap = householdCap(found.owner);
  while (book.acks.length > cap) book.acks.shift();
}

function markNow(engine) {
  const ts = clock(engine);
  eachEngine(engine, (owner) => {
    bookOf(owner).mark = ts;
  });
  if (!engine.devices && Array.isArray(engine.engines)) {
    bookOf(engine).mark = ts;
  }
}

function changesNow(engine, sinceTs, quietMs) {
  if (sinceTs == null) {
    const mark = markOf(engine);
    if (mark == null) throw new HubvikError('CHANGES_MARK_IS_REQUIRED', 'changes mark is required');
    return changesOf(engine, mark, quietMs);
  }
  return changesOf(engine, sinceTs, quietMs);
}

function groupsOf(engine) {
  const names = new Set();
  eachEngine(engine, (owner) => {
    if (!owner.devices) return;
    for (const device of owner.devices.values()) {
      if (typeof device.householdGroup === 'string' && device.householdGroup.length > 0) {
        names.add(device.householdGroup);
      }
    }
  });
  return [...names].sort();
}

function recordOf(engine, now) {
  if (badTime(now)) throw new HubvikError('RECORD_NOW_IS_INVALID', 'record now is invalid');
  const house = houseOf(engine, now);
  return {
    now,
    devices: house.devices,
    groups: groupsOf(engine),
    attention: attentionOf(engine, now),
    mark: markOf(engine),
    blind: house.blind,
  };
}

function stringsOf(state, key) {
  if (!state || !state[key]) return [];
  const value = state[key];
  const list = typeof value.toArray === 'function' ? value.toArray() : value;
  if (!Array.isArray(list)) return [];
  return list.map((item) => String(item)).sort();
}

function deviceOf(engine, id, now) {
  if (badDevice(id)) throw new HubvikError('DEVICE_CARD_IS_INVALID', 'device card is invalid');
  if (badTime(now))
    throw new HubvikError('DEVICE_CARD_NOW_IS_INVALID', 'device card now is invalid');
  const found = findDevice(engine, id);
  if (!found) throw new HubvikError('DEVICE_CARD_IS_UNKNOWN', 'device card is unknown');
  const house = houseOf(engine, now).devices.find((row) => row.device === id);
  const cap = listCap(engine);
  const destinationState = found.device.states && found.device.states.get('new-destination');
  const familyState = found.device.states && found.device.states.get('new-domain-family');
  const portState = found.device.states && found.device.states.get('new-port');
  let story = null;
  if (found.device.incident && typeof engine.story === 'function') {
    try {
      story = engine.story(found.device.incident.id).text;
    } catch {
      story = null;
    }
  }
  return {
    device: id,
    name: found.device.displayName || null,
    group: found.device.householdGroup || null,
    suggestion: house ? house.suggestion : null,
    assigned: found.device.deviceClass || null,
    lastSeen: found.device.lastTs,
    destinations: stringsOf(destinationState, 'dsts').slice(0, cap),
    families: stringsOf(familyState, 'families').slice(0, cap),
    ports: stringsOf(portState, 'ports').slice(0, cap),
    incident: house ? house.incident : null,
    story,
    advice: house ? house.advice : null,
    readiness: house ? house.readiness : null,
  };
}

function groupOf(engine, name, now) {
  if (typeof name !== 'string' || name.length === 0 || FORBIDDEN_KEYS.has(name)) {
    throw new HubvikError('GROUP_NAME_IS_INVALID', 'group name is invalid');
  }
  if (badTime(now)) throw new HubvikError('GROUP_NOW_IS_INVALID', 'group now is invalid');
  const house = houseOf(engine, now).devices.filter((row) => row.group === name);
  const attention = attentionOf(engine, now).items.filter((row) => row.group === name);
  return { name, now, devices: house, attention };
}

function countWord(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

function sinceMarkOf(engine, quietMs) {
  const mark = markOf(engine);
  if (mark == null) throw new HubvikError('CHANGES_MARK_IS_REQUIRED', 'changes mark is required');
  const changes = changesOf(engine, mark, quietMs);
  const text = [
    `Since ${mark}:`,
    `${countWord(changes.devicesFirstSeen.length, 'device first seen', 'devices first seen')},`,
    `${countWord(changes.incidentsOpened.length, 'incident opened', 'incidents opened')},`,
    `${countWord(changes.incidentsClosed.length, 'incident closed', 'incidents closed')},`,
    `${countWord(changes.devicesQuiet.length, 'device gone quiet', 'devices gone quiet')}.`,
  ].join(' ');
  return { mark, text, changes };
}

function dropDevice(engine, deviceId) {
  eachEngine(engine, (owner) => {
    const book = owner._household;
    if (!book) return;
    const incidentIds = new Set();
    for (const row of book.events) {
      if (row.device === deviceId && typeof row.incident === 'string')
        incidentIds.add(row.incident);
    }
    const device = owner.devices && owner.devices.get(deviceId);
    if (device && device.incident) incidentIds.add(device.incident.id);
    book.events = book.events.filter((row) => row.device !== deviceId);
    book.acks = book.acks.filter((id) => !incidentIds.has(id));
    for (const detector of Object.keys(book.waves)) {
      book.waves[detector] = book.waves[detector].filter((id) => id !== deviceId);
    }
  });
}

function exportHousehold(engine) {
  const book = bookOf(engine);
  return {
    events: book.events.map((row) => ({ ...row })),
    acks: book.acks.slice(),
    mark: book.mark,
    waves: { ...book.waves },
    incidentSeq: engine.incidentSeq || 0,
  };
}

function readHousehold(raw, cap) {
  if (raw == null) return null;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new HubvikError('HOUSEHOLD_BOOK_IS_INVALID', 'household book is invalid');
  }
  assertSafeKeys(raw, 'household');
  if (!Array.isArray(raw.events) || !Array.isArray(raw.acks)) {
    throw new HubvikError('HOUSEHOLD_BOOK_IS_INVALID', 'household book is invalid');
  }
  if (raw.events.length > cap || raw.acks.length > cap) {
    throw new HubvikError('HOUSEHOLD_BOOK_EXCEEDS_CAP', 'household book exceeds cap');
  }
  const events = [];
  for (const row of raw.events) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      throw new HubvikError('HOUSEHOLD_BOOK_IS_INVALID', 'household book is invalid');
    }
    assertSafeKeys(row, 'household event');
    if (!KINDS.has(row.kind) || typeof row.ts !== 'number' || typeof row.device !== 'string') {
      throw new HubvikError('HOUSEHOLD_BOOK_IS_INVALID', 'household book is invalid');
    }
    events.push({ ...row });
  }
  const acks = [];
  for (const id of raw.acks) {
    if (typeof id !== 'string' || id.length === 0 || FORBIDDEN_KEYS.has(id)) {
      throw new HubvikError('HOUSEHOLD_BOOK_IS_INVALID', 'household book is invalid');
    }
    acks.push(id);
  }
  let mark = null;
  if (raw.mark != null) {
    if (typeof raw.mark !== 'number' || !Number.isFinite(raw.mark)) {
      throw new HubvikError('HOUSEHOLD_BOOK_IS_INVALID', 'household book is invalid');
    }
    mark = raw.mark;
  }
  const waves = Object.create(null);
  if (raw.waves != null) {
    if (!raw.waves || typeof raw.waves !== 'object' || Array.isArray(raw.waves)) {
      throw new HubvikError('HOUSEHOLD_BOOK_IS_INVALID', 'household book is invalid');
    }
    assertSafeKeys(raw.waves, 'household waves');
    for (const key of Object.keys(raw.waves)) {
      const list = raw.waves[key];
      if (!Array.isArray(list) || list.some((id) => typeof id !== 'string')) {
        throw new HubvikError('HOUSEHOLD_BOOK_IS_INVALID', 'household book is invalid');
      }
      waves[key] = list.slice();
    }
  }
  const incidentSeq =
    typeof raw.incidentSeq === 'number' && Number.isInteger(raw.incidentSeq) && raw.incidentSeq >= 0
      ? raw.incidentSeq
      : 0;
  return { events, acks, mark, waves, incidentSeq };
}

function importHousehold(engine, raw) {
  const parsed = readHousehold(raw, householdCap(engine));
  if (!parsed) {
    engine._household = { events: [], acks: [], mark: null, waves: Object.create(null) };
    return;
  }
  engine._household = {
    events: parsed.events,
    acks: parsed.acks,
    mark: parsed.mark,
    waves: parsed.waves,
  };
  if (parsed.incidentSeq > (engine.incidentSeq || 0)) engine.incidentSeq = parsed.incidentSeq;
}

/**
 * Merge shard household books and keep the newest rows inside `cap`.
 * @param {any[]} books
 * @param {number} cap
 */
function mergeHousehold(books, cap) {
  /** @type {any[]} */
  const events = [];
  /** @type {string[]} */
  const acks = [];
  let mark = null;
  const waves = Object.create(null);
  let incidentSeq = 0;
  for (const book of books) {
    if (!book) continue;
    if (Array.isArray(book.events)) events.push(...book.events);
    if (Array.isArray(book.acks)) {
      for (const id of book.acks) {
        if (!acks.includes(id)) acks.push(id);
      }
    }
    if (typeof book.mark === 'number' && (mark == null || book.mark > mark)) mark = book.mark;
    if (book.waves && typeof book.waves === 'object') {
      for (const key of Object.keys(book.waves)) {
        const list = Array.isArray(book.waves[key]) ? book.waves[key] : [];
        const seen = waves[key] || [];
        for (const id of list) {
          if (!seen.includes(id)) seen.push(id);
        }
        waves[key] = seen;
      }
    }
    if (typeof book.incidentSeq === 'number' && book.incidentSeq > incidentSeq) {
      incidentSeq = book.incidentSeq;
    }
  }
  events.sort((a, b) => a.ts - b.ts || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));
  while (events.length > cap) events.shift();
  while (acks.length > cap) acks.shift();
  return { events, acks, mark, waves: { ...waves }, incidentSeq };
}

function freezeIncident(incident) {
  if (!incident) return null;
  return {
    id: incident.id,
    device: incident.device,
    stages: [...incident.stages],
    raw: incident.raw,
    score: incident.score,
    severity: incident.severity,
    anomalyIds: incident.anomalyIds.slice(),
    detectors: incident.detectors.slice(),
    firstTs: incident.firstTs,
    lastTs: incident.lastTs,
    lines: incident.lines.slice(),
    groupWeight: incident.groupWeight ? [...incident.groupWeight.entries()] : [],
  };
}

function stringList(value) {
  if (!Array.isArray(value)) return false;
  for (let i = 0; i < value.length; i += 1) {
    if (typeof value[i] !== 'string') return false;
  }
  return true;
}

function thawIncident(raw) {
  if (raw == null) return null;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new HubvikError('CHECKPOINT_INCIDENT_IS_INVALID', 'checkpoint incident is invalid');
  }
  assertSafeKeys(raw, 'incident');
  if (typeof raw.id !== 'string' || typeof raw.device !== 'string') {
    throw new HubvikError('CHECKPOINT_INCIDENT_IS_INVALID', 'checkpoint incident is invalid');
  }
  if (raw.stages != null && !stringList(raw.stages)) {
    throw new HubvikError('CHECKPOINT_INCIDENT_IS_INVALID', 'checkpoint incident is invalid');
  }
  if (raw.anomalyIds != null && !stringList(raw.anomalyIds)) {
    throw new HubvikError('CHECKPOINT_INCIDENT_IS_INVALID', 'checkpoint incident is invalid');
  }
  if (raw.detectors != null && !stringList(raw.detectors)) {
    throw new HubvikError('CHECKPOINT_INCIDENT_IS_INVALID', 'checkpoint incident is invalid');
  }
  if (raw.lines != null && !stringList(raw.lines)) {
    throw new HubvikError('CHECKPOINT_INCIDENT_IS_INVALID', 'checkpoint incident is invalid');
  }
  if (
    (raw.firstTs != null && (typeof raw.firstTs !== 'number' || !Number.isFinite(raw.firstTs))) ||
    (raw.lastTs != null && (typeof raw.lastTs !== 'number' || !Number.isFinite(raw.lastTs)))
  ) {
    throw new HubvikError('CHECKPOINT_INCIDENT_IS_INVALID', 'checkpoint incident is invalid');
  }
  return {
    id: raw.id,
    device: raw.device,
    stages: new Set(Array.isArray(raw.stages) ? raw.stages : []),
    raw: typeof raw.raw === 'number' ? raw.raw : 0,
    score: typeof raw.score === 'number' ? raw.score : 0,
    severity: typeof raw.severity === 'string' ? raw.severity : 'medium',
    anomalyIds: Array.isArray(raw.anomalyIds) ? raw.anomalyIds.slice() : [],
    detectors: Array.isArray(raw.detectors) ? raw.detectors.slice() : [],
    firstTs: raw.firstTs,
    lastTs: raw.lastTs,
    lines: Array.isArray(raw.lines) ? raw.lines.slice() : [],
    groupWeight: new Map(Array.isArray(raw.groupWeight) ? raw.groupWeight : []),
  };
}

function signBody(key, body) {
  const mac = createHmac('sha256', key).update(canonical(body)).digest('hex');
  return { ...body, sig: { alg: 'HMAC-SHA256', mac } };
}

function hasRate(value, seen) {
  if (!value || typeof value !== 'object') return false;
  if (seen.has(value)) return false;
  seen.add(value);
  for (const key of Object.keys(value)) {
    if (RATE_KEYS.has(key)) return true;
    if (hasRate(value[key], seen)) return true;
  }
  return false;
}

function exportRecordOf(engine, opts) {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts)) {
    throw new HubvikError('RECORD_EXPORT_IS_INVALID', 'record export is invalid');
  }
  assertSafeKeys(opts, 'exportRecord');
  if (typeof opts.key !== 'string' && !Buffer.isBuffer(opts.key)) {
    throw new HubvikError('RECORD_KEY_IS_INVALID', 'record key is invalid');
  }
  if (badTime(opts.now)) throw new HubvikError('RECORD_NOW_IS_INVALID', 'record now is invalid');
  const body = { v: 1, record: recordOf(engine, opts.now) };
  return signBody(opts.key, body);
}

/**
 * Check a signed household record. A detection-rate field fails the check.
 * @param {object} doc
 * @param {string | Buffer} key
 * @returns {boolean}
 */
function verifyRecord(doc, key) {
  if (typeof key !== 'string' && !Buffer.isBuffer(key)) return false;
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
  try {
    assertSafeKeys(doc, 'record');
  } catch {
    return false;
  }
  if (hasRate(doc, new Set())) return false;
  if (doc.v !== 1 || !doc.record || typeof doc.record !== 'object') return false;
  const mac = doc.sig && doc.sig.mac;
  if (
    !doc.sig ||
    doc.sig.alg !== 'HMAC-SHA256' ||
    typeof mac !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(mac)
  ) {
    return false;
  }
  const expected = Buffer.from(
    createHmac('sha256', key).update(canonical(doc)).digest('hex'),
    'hex',
  );
  const actual = Buffer.from(mac, 'hex');
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

const recordMethods = {
  /** @this {any} @param {string} device @param {string | null} name */
  setDisplayName(device, name) {
    setDisplayNameOf(this, device, name);
  },
  /** @this {any} @param {string} device @param {string | null} group */
  setHouseholdGroup(device, group) {
    setHouseholdGroupOf(this, device, group);
  },
  /** @this {any} @param {string} incidentId */
  acknowledge(incidentId) {
    acknowledgeOf(this, incidentId);
  },
  /** @this {any} */
  mark() {
    markNow(this);
  },
  /** @this {any} @param {number} now */
  record(now) {
    return recordOf(this, now);
  },
  /** @this {any} @param {string} id @param {number} now */
  device(id, now) {
    return deviceOf(this, id, now);
  },
  /** @this {any} @param {string} name @param {number} now */
  group(name, now) {
    return groupOf(this, name, now);
  },
  /** @this {any} @param {number} [quietMs] */
  sinceMark(quietMs) {
    return sinceMarkOf(this, quietMs);
  },
  /** @this {any} @param {{ key: string | Buffer, now: number }} opts */
  exportRecord(opts) {
    return exportRecordOf(this, opts);
  },
};

module.exports = {
  recordMethods,
  verifyRecord,
  noteSeen,
  noteIncidentOpened,
  noteWave,
  dropDevice,
  exportHousehold,
  importHousehold,
  readHousehold,
  mergeHousehold,
  freezeIncident,
  thawIncident,
  acksOf,
  eventsOf,
  markOf,
  changesNow,
  householdCap,
};

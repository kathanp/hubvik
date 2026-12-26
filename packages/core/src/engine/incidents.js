'use strict';

const STAGES = require('../data/stages.json');
const { noteIncidentOpened } = require('./record');

const HOUR = 3600e3;
const HALF_LIFE = 6 * HOUR;
/** @type {Record<string, number>} */
const WEIGHT = { info: 5, low: 10, medium: 25, high: 50, critical: 80 };

/**
 * @param {any} anomaly
 * @returns {number}
 */
function weightOf(anomaly) {
  return (WEIGHT[anomaly.severity] || 10) * (anomaly.confidence || 0);
}

/**
 * Alert weight counts discovered and bypassed anomalies only. The emitted
 * incident score still uses every anomaly.
 * @param {any} engine
 * @param {any} incident
 * @param {any} anomaly
 * @returns {void}
 */
function noteFdr(engine, incident, anomaly) {
  if (!engine.opts.fdr) return;
  const verdict = anomaly.data && anomaly.data.fdr;
  if (verdict === 'discover' || verdict === 'bypass') {
    incident.fdrRaw = (incident.fdrRaw || 0) + weightOf(anomaly);
  }
}

/**
 * @param {any} incident
 * @param {number} elapsed
 */
function decay(incident, elapsed) {
  const factor = 0.5 ** (elapsed / HALF_LIFE);
  incident.raw *= factor;
  if (!incident.groupWeight) return;
  for (const key of incident.groupWeight.keys()) {
    incident.groupWeight.set(key, incident.groupWeight.get(key) * factor);
  }
}

/**
 * Same dedupGroup on one device inside the incident window counts once.
 * @param {any} incident
 * @param {any} anomaly
 */
function addWeight(incident, anomaly) {
  const weight = weightOf(anomaly);
  const group = (anomaly.data && anomaly.data.family) || anomaly.dedupGroup;
  if (!group) {
    incident.raw += weight;
    return;
  }
  if (!incident.groupWeight) incident.groupWeight = new Map();
  const prev = incident.groupWeight.get(group) || 0;
  if (weight > prev) {
    incident.raw += weight - prev;
    incident.groupWeight.set(group, weight);
  }
}

/**
 * @param {any} incident
 */
function scoreOf(incident) {
  const mult = incident.stages.size <= 1 ? 1 : 1.5 ** (incident.stages.size - 1);
  incident.score = Math.round(Math.min(100, incident.raw * mult));
  incident.severity =
    incident.stages.size >= 2 || incident.score >= 70
      ? 'critical'
      : incident.score >= 40
        ? 'high'
        : 'medium';
}

/**
 * @param {any} incident
 */
function payload(incident) {
  const body = {
    id: incident.id,
    device: incident.device,
    stages: [...incident.stages],
    score: incident.score,
    severity: incident.severity,
    anomalyIds: incident.anomalyIds.slice(),
    firstTs: incident.firstTs,
    lastTs: incident.lastTs,
    summary: `${incident.device} ${incident.lines.join(', then ')}`,
  };
  if (incident.data && incident.data.drift) {
    /** @type {any} */ (body).data = { drift: incident.data.drift };
  }
  return body;
}

/**
 * Group one anomaly into the device's open incident and emit `incident`.
 * @param {any} engine
 * @param {any} device
 * @param {any} anomaly
 */
function noteIncident(engine, device, anomaly) {
  if (anomaly._skipScore) {
    delete anomaly._skipScore;
    return;
  }
  const windowMs = engine.opts.incidentWindowMs;
  let incident = device.incident;
  if (!incident || anomaly.ts - incident.lastTs > windowMs) {
    engine.incidentSeq += 1;
    incident = {
      id: `i${engine.incidentSeq}`,
      device: device.id,
      stages: new Set(),
      raw: 0,
      score: 0,
      severity: 'medium',
      anomalyIds: [],
      detectors: [],
      firstTs: anomaly.ts,
      lastTs: anomaly.ts,
      lines: [],
      groupWeight: new Map(),
    };
    device.incident = incident;
    noteIncidentOpened(engine, incident);
  } else {
    decay(incident, Math.max(0, anomaly.ts - incident.lastTs));
  }
  const stage = /** @type {Record<string, string>} */ (STAGES)[anomaly.detector];
  if (stage) incident.stages.add(stage);
  incident.lastTs = anomaly.ts;
  incident.anomalyIds.push(anomaly.id);
  incident.detectors.push(anomaly.detector);
  if (incident.lines.length < 8) incident.lines.push(`${anomaly.detector}: ${anomaly.actual}`);
  if (engine.opts.scoring === 'lr' && typeof engine._llrOf === 'function') {
    const llr = engine._llrOf(anomaly);
    engine._addLlr(incident, anomaly, llr);
    engine._posterior(incident, anomaly.ts);
  } else {
    addWeight(incident, anomaly);
    scoreOf(incident);
  }
  noteFdr(engine, incident, anomaly);
  anomaly.incidentId = incident.id;
  const body = /** @type {any} */ (payload(incident));
  if (engine.opts.scoring === 'lr') {
    body.posterior = incident.posterior;
    body.contributions = (incident.contrib || []).map((/** @type {any} */ row) => ({
      detector: row.detector,
      llr: row.llr,
      anomalyId: row.anomalyId,
    }));
  }
  engine.emit('incident', body);
  if (typeof engine._considerAlert === 'function') {
    engine._considerAlert(device, incident, anomaly, 'incident');
  }
}

/**
 * Halve the score of the incident that contains this anomaly.
 * @param {any} engine
 * @param {string} anomalyId
 */
function ackIncident(engine, anomalyId) {
  for (const device of engine.devices.values()) {
    const incident = device.incident;
    if (!incident || !incident.anomalyIds.includes(anomalyId)) continue;
    if (engine.opts.scoring === 'lr' && incident.contrib) {
      for (const row of incident.contrib) row.llr *= 0.5;
      if (typeof engine._posterior === 'function') engine._posterior(incident, incident.lastTs);
    } else {
      incident.raw *= 0.5;
      scoreOf(incident);
    }
    const body = /** @type {any} */ (payload(incident));
    if (engine.opts.scoring === 'lr') {
      body.posterior = incident.posterior;
      body.contributions = (incident.contrib || []).map((/** @type {any} */ row) => ({
        detector: row.detector,
        llr: row.llr,
        anomalyId: row.anomalyId,
      }));
    }
    engine.emit('incident', body);
    return;
  }
}

module.exports = { noteIncident, ackIncident, payload, weightOf };

'use strict';

/**
 * Scan controller — thin HTTP layer. All business logic lives in
 * services/scan/scanService.js.
 *
 *   POST /api/scan/analyze   public  — body: { payload: "<decoded QR string>" }
 *   GET  /api/scan/:id       public  — result by id (reduced "public" view)
 *   GET  /api/admin/scans    ADMIN   — paginated list (full view)
 *
 * The ONLY client-controlled input to a scan is the payload string. Any other
 * body field (riskScore, riskLevel, evidence, hasConfirmedThreatIndicator, …)
 * is never read. `qr_data` is accepted as an alias of `payload` (name used in
 * the original API sketch); sending both is rejected as ambiguous.
 */

const Scan = require('../models/Scan');
const { PAYLOAD_TYPES, RISK_LEVELS, ANALYSIS_STATUSES } = require('../models/constants');
const { createScanService, ScanError } = require('../services/analysisService');
const { fullView, publicView } = require('../services/scanView');

let scanService = createScanService();

/** Test seam: replace the service instance (production never calls this). */
function setScanService(svc) { scanService = svc; }

const ID_RE = /^[a-f0-9]{24}$/i;
const err = (res, status, code, message) => res.status(status).json({ error: { code, message } });

async function analyze(req, res, next) {
  try {
    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return err(res, 400, 'VALIDATION_ERROR', 'Request body must be a JSON object.');
    }
    const hasPayload = Object.prototype.hasOwnProperty.call(body, 'payload');
    const hasAlias = Object.prototype.hasOwnProperty.call(body, 'qr_data');
    if (hasPayload && hasAlias) {
      return err(res, 400, 'VALIDATION_ERROR', 'Send either "payload" or "qr_data", not both.');
    }
    const payload = hasPayload ? body.payload : body.qr_data;

    const { scan, explanationStatus } = await scanService.analyze(payload);
    return res.status(201).json({ scan, explanationStatus });
  } catch (e) {
    if (e instanceof ScanError) {
      if (e.status === 503) res.set('Retry-After', '5');
      return err(res, e.status, e.code, e.message);
    }
    return next(e);
  }
}

async function getScan(req, res, next) {
  try {
    const { id } = req.params;
    if (typeof id !== 'string' || !ID_RE.test(id)) {
      return err(res, 400, 'INVALID_ID', 'Scan id must be a 24-character hex string.');
    }
    const scan = await Scan.findById(id).lean();
    if (!scan) return err(res, 404, 'NOT_FOUND', 'Scan not found.');
    return res.json({ scan: publicView(scan) });
  } catch (e) {
    return next(e);
  }
}

function intParam(raw, def, min, max) {
  if (raw === undefined) return def;
  if (typeof raw !== 'string' || !/^\d{1,6}$/.test(raw)) return null;
  const n = Number(raw);
  return n < min || n > max ? null : n;
}

function enumParam(raw, allowed) {
  if (raw === undefined) return { ok: true, value: undefined };
  return typeof raw === 'string' && allowed.includes(raw) ? { ok: true, value: raw } : { ok: false };
}

async function listScans(req, res, next) {
  try {
    const page = intParam(req.query.page, 1, 1, 100000);
    const limit = intParam(req.query.limit, 20, 1, 100);
    if (page === null || limit === null) {
      return err(res, 400, 'VALIDATION_ERROR', 'page must be 1-100000 and limit 1-100.');
    }
    const filter = {};
    for (const [key, allowed] of [
      ['riskLevel', RISK_LEVELS],
      ['payloadType', PAYLOAD_TYPES],
      ['analysisStatus', ANALYSIS_STATUSES],
    ]) {
      const r = enumParam(req.query[key], allowed);
      if (!r.ok) return err(res, 400, 'VALIDATION_ERROR', `Invalid ${key}.`);
      if (r.value !== undefined) filter[key] = r.value;
    }

    const [items, total] = await Promise.all([
      Scan.find(filter).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit).lean(),
      Scan.countDocuments(filter),
    ]);
    return res.json({ items: items.map(fullView), page, limit, total });
  } catch (e) {
    return next(e);
  }
}

module.exports = { analyze, getScan, listScans, setScanService };

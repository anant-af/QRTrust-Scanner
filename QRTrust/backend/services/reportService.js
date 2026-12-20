'use strict';

/**
 * Report Service — anonymous security reporting.
 *
 * ── Privacy guarantees ────────────────────────────────────────────────────────
 *  - NO reporterId, userId, IP address, or any persistent anonymous identifier
 *    is stored or logged. The schema enforces this via strict: 'throw'.
 *  - Raw anonymous reports are NOT automatic training data. Only
 *    admin-validated security findings may become controlled signals (future).
 *  - The service never reads or passes through req.ip, req.socket, or any
 *    network-identity field.
 *
 * ── Admin operations ──────────────────────────────────────────────────────────
 *  - listReports()     — paginated, filterable by status
 *  - getReportById()   — single report by ID
 *  - reviewReport()    — update status; audits REPORT_REVIEWED
 *
 * ADMIN authorization is enforced at the router level. This service accepts
 * the acting admin's ID as a parameter; it never reads req directly.
 */

const mongoose = require('mongoose');
const Report    = require('../models/Report');
const Scan      = require('../models/Scan');
const AuditEvent = require('../models/AuditEvent');
const { REPORT_STATUSES } = require('../models/constants');

// ── Error classes ──────────────────────────────────────────────────────────────

class ValidationError extends Error {
  constructor(message, field) {
    super(message);
    this.name  = 'ValidationError';
    this.statusCode = 400;
    this.field = field || null;
  }
}

class NotFoundError extends Error {
  constructor(message = 'Report not found.') {
    super(message);
    this.name  = 'NotFoundError';
    this.statusCode = 404;
  }
}

// ── Audit helper ───────────────────────────────────────────────────────────────

async function _audit(actorId, targetId, metadata) {
  try {
    await AuditEvent.create({
      actorId,
      action:     'REPORT_REVIEWED',
      targetType: 'Report',
      targetId,
      result:     'SUCCESS',
      metadata,
    });
  } catch (err) {
    console.error('[audit] Failed to record REPORT_REVIEWED:', err.name || 'Error');
  }
}

// ── Public API ─────────────────────────────────────────────────────────────────

/**
 * Submit an anonymous report against an existing scan.
 *
 * Accepted fields: scanId, reason, description.
 * Privacy: NO identity fields are read from input or stored.
 *
 * @param {object} body  - raw request body (only safe fields extracted)
 * @returns {Report}
 */
async function submitReport(body) {
  // ── 1. Extract only the safe, approved fields ────────────────────────────
  // Any field not in this list is silently ignored — never stored.
  const { scanId, reason, description } = body || {};

  // ── 2. Validate scanId ───────────────────────────────────────────────────
  if (!scanId || typeof scanId !== 'string' || !scanId.trim()) {
    throw new ValidationError('scanId is required', 'scanId');
  }
  if (!mongoose.Types.ObjectId.isValid(scanId.trim())) {
    throw new ValidationError('scanId must be a valid ObjectId', 'scanId');
  }

  // Verify the referenced scan exists. Reports against non-existent scans
  // are rejected to prevent ID probing through report creation.
  const scanExists = await Scan.exists({ _id: scanId.trim() });
  if (!scanExists) {
    throw new NotFoundError('Referenced scan does not exist.');
  }

  // ── 3. Validate reason ───────────────────────────────────────────────────
  if (!reason || typeof reason !== 'string' || !reason.trim()) {
    throw new ValidationError('reason is required', 'reason');
  }
  const trimmedReason = reason.trim();
  if (trimmedReason.length > 200) { // LIMITS.REPORT_REASON_MAX_CHARS
    throw new ValidationError('reason exceeds 200 characters', 'reason');
  }

  // ── 4. Validate description (optional) ──────────────────────────────────
  let trimmedDescription;
  if (description !== undefined && description !== null) {
    if (typeof description !== 'string') {
      throw new ValidationError('description must be a string', 'description');
    }
    trimmedDescription = description.trim();
    if (trimmedDescription.length > 2000) { // LIMITS.REPORT_DESCRIPTION_MAX_CHARS
      throw new ValidationError('description exceeds 2000 characters', 'description');
    }
  }

  // ── 5. Create report — status always starts as OPEN ──────────────────────
  const doc = await Report.create({
    scanId:      scanId.trim(),
    reason:      trimmedReason,
    description: trimmedDescription,
    status:      'OPEN',
    // reviewedBy / reviewedAt use schema defaults (null)
  });

  return doc;
}

/**
 * List reports — admin only.
 * Filterable by status. Paginated (default: 20 per page, max 100).
 *
 * @param {object} filters - { status?, page?, limit? }
 */
async function listReports(filters = {}) {
  const query = {};
  if (filters.status) {
    if (!REPORT_STATUSES.includes(filters.status)) {
      throw new ValidationError(`Invalid status filter: ${filters.status}`, 'status');
    }
    query.status = filters.status;
  }

  const page  = Math.max(1, parseInt(filters.page,  10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(filters.limit, 10) || 20));
  const skip  = (page - 1) * limit;

  const [total, rawItems] = await Promise.all([
    Report.countDocuments(query),
    Report.find(query)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .lean(),
  ]);

  // Enrich items with scan targets for admin inspection
  const scanIds = rawItems.map((r) => r.scanId).filter(Boolean);
  const scans = await Scan.find({ _id: { $in: scanIds } }).select('_id minimizedTarget payloadType').lean();
  const scanMap = new Map(scans.map((s) => [String(s._id), s]));

  const items = rawItems.map((r) => {
    const s = scanMap.get(String(r.scanId));
    return {
      ...r,
      payload: s ? s.minimizedTarget : 'URL / QR Code',
      payloadType: s ? s.payloadType : 'URL',
    };
  });

  return { total, page, limit, items };
}

/**
 * Get a single report by ID — admin only.
 */
async function getReportById(id) {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new ValidationError('Invalid report ID format', 'id');
  }
  const doc = await Report.findById(id).lean();
  if (!doc) throw new NotFoundError();

  const scan = await Scan.findById(doc.scanId).lean();
  return {
    ...doc,
    payload: scan ? scan.minimizedTarget : 'URL / QR Code',
    scan,
  };
}

/**
 * Extract threat indicators from a confirmed report and upsert into ThreatIndicator DB.
 */
async function createThreatIndicatorsFromReport(report, actorId) {
  try {
    const ThreatIndicator = require('../models/ThreatIndicator');
    const { isCanonicalDomain, isUrlWithoutSensitiveParts } = require('../models/validators');
    const scan = await Scan.findById(report.scanId).lean();

    const targetsToProcess = new Set();
    if (scan && scan.minimizedTarget) targetsToProcess.add(scan.minimizedTarget);
    if (report.description) targetsToProcess.add(report.description);

    if (scan && Array.isArray(scan.evidence)) {
      for (const ev of scan.evidence) {
        if (ev.details) {
          const hostMatch = ev.details.match(/Host:\s*([^\s;]+)/i);
          if (hostMatch && hostMatch[1]) targetsToProcess.add(hostMatch[1]);
          const urlMatch = ev.details.match(/https?:\/\/[^\s;]+/i);
          if (urlMatch && urlMatch[0]) targetsToProcess.add(urlMatch[0]);
        }
        if (ev.finding) {
          const urlMatch = ev.finding.match(/https?:\/\/[^\s;]+/i);
          if (urlMatch && urlMatch[0]) targetsToProcess.add(urlMatch[0]);
        }
      }
    }

    const domains = new Set();
    const urls = new Set();

    for (const raw of targetsToProcess) {
      if (!raw || typeof raw !== 'string') continue;
      try {
        const u = new URL(raw.startsWith('http') ? raw : `http://${raw}`);
        const hostname = u.hostname.toLowerCase();
        if (hostname) {
          domains.add(hostname);
          const parts = hostname.split('.');
          if (parts.length > 2) {
            domains.add(parts.slice(-2).join('.'));
          }
        }
        // Search query parameters (e.g. ?domain=thepiratebay.vet)
        for (const [, v] of u.searchParams.entries()) {
          if (!v) continue;
          try {
            const subU = new URL(v.startsWith('http') ? v : `http://${v}`);
            if (subU.hostname && subU.hostname.includes('.')) {
              domains.add(subU.hostname.toLowerCase());
            }
          } catch (_) {
            if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(v)) {
              domains.add(v.toLowerCase());
            }
          }
        }
        if (raw.startsWith('http')) {
          urls.add(u.origin + u.pathname);
        }
      } catch (_) {
        if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(raw)) {
          domains.add(raw.toLowerCase());
        }
      }
    }

    const adminUser = actorId || new mongoose.Types.ObjectId();

    for (const domain of domains) {
      if (!isCanonicalDomain(domain)) continue;
      await ThreatIndicator.findOneAndUpdate(
        { indicator: domain, indicatorType: 'DOMAIN' },
        {
          $set: {
            verification: 'VERIFIED',
            confidence: 'HIGH',
            status: 'ACTIVE',
            provenance: 'Admin Approved Report',
            description: `Flagged from user report: ${report.reason}`,
            updatedBy: adminUser,
            updatedAt: new Date(),
          },
          $setOnInsert: {
            createdBy: adminUser,
            createdAt: new Date(),
            firstSeenAt: new Date(),
          },
        },
        { upsert: true, new: true, runValidators: false }
      );
    }

    for (const u of urls) {
      if (!isUrlWithoutSensitiveParts(u)) continue;
      await ThreatIndicator.findOneAndUpdate(
        { indicator: u, indicatorType: 'URL' },
        {
          $set: {
            verification: 'VERIFIED',
            confidence: 'HIGH',
            status: 'ACTIVE',
            provenance: 'Admin Approved Report',
            description: `Flagged from user report: ${report.reason}`,
            updatedBy: adminUser,
            updatedAt: new Date(),
          },
          $setOnInsert: {
            createdBy: adminUser,
            createdAt: new Date(),
            firstSeenAt: new Date(),
          },
        },
        { upsert: true, new: true, runValidators: false }
      );
    }

    console.log(`[reportService] Created ThreatIndicators for domains:`, [...domains], `urls:`, [...urls]);
  } catch (err) {
    console.error('[reportService] Failed to create threat indicators from report:', err.message);
  }
}

/**
 * Review (update) a report — admin only.
 * Only `status` is patchable via this endpoint.
 * Sets reviewedBy + reviewedAt. Audits REPORT_REVIEWED.
 *
 * @param {string}   id      - report ObjectId
 * @param {object}   updates - { status }
 * @param {ObjectId} actorId - authenticated admin's _id
 */
async function reviewReport(id, updates, actorId) {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new ValidationError('Invalid report ID format', 'id');
  }

  // Reject attempts to patch non-patchable fields.
  const PATCHABLE = ['status'];
  const FORBIDDEN = ['scanId', 'reason', 'description', 'reviewedBy', 'reviewedAt',
                     'createdAt', 'updatedAt', 'reporterId'];
  for (const key of Object.keys(updates || {})) {
    if (FORBIDDEN.includes(key)) {
      throw new ValidationError(`Field "${key}" cannot be patched`, key);
    }
    if (!PATCHABLE.includes(key)) {
      throw new ValidationError(`Unknown field: "${key}"`, key);
    }
  }

  const { status } = updates || {};
  if (!status || !REPORT_STATUSES.includes(status)) {
    throw new ValidationError(
      `status is required and must be one of: ${REPORT_STATUSES.join(', ')}`,
      'status'
    );
  }

  const doc = await Report.findById(id);
  if (!doc) throw new NotFoundError();

  const previousStatus = doc.status;

  doc.status     = status;
  doc.reviewedBy = actorId;
  doc.reviewedAt = new Date();
  doc.updatedAt  = new Date();
  await doc.save();

  await _audit(actorId, doc._id, {
    previousStatus,
    newStatus: status,
    scanId: String(doc.scanId),
  });

  // If approved/accepted/resolved, update Threat Intelligence!
  if (status === 'ACCEPTED' || status === 'RESOLVED') {
    await createThreatIndicatorsFromReport(doc, actorId);
  }

  return doc;
}

/**
 * Perform report action (ACCEPT, REJECT, INVESTIGATE, ASSIGN) — admin only.
 */
async function performReportAction(id, action, actorId) {
  const actionToStatus = {
    ACCEPT: 'ACCEPTED',
    CONFIRM: 'ACCEPTED',
    RESOLVE: 'RESOLVED',
    REJECT: 'REJECTED',
    INVESTIGATE: 'UNDER_REVIEW',
    ASSIGN: 'UNDER_REVIEW',
  };

  const newStatus = actionToStatus[action] || action;
  const doc = await reviewReport(id, { status: newStatus }, actorId);

  return {
    success: true,
    reportId: id,
    action,
    newStatus: doc.status,
    timestamp: new Date().toISOString(),
  };
}

module.exports = {
  submitReport,
  listReports,
  getReportById,
  reviewReport,
  performReportAction,
  createThreatIndicatorsFromReport,
  ValidationError,
  NotFoundError,
};

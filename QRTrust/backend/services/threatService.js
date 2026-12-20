'use strict';

/**
 * Threat Lookup Service — internal threat-indicator lookup and management.
 *
 * No external APIs. All indicators are managed exclusively through this service.
 *
 * Duplicate handling strategy:
 *   canonicalize → findOne({ indicator, indicatorType }) → updateOrCreate
 *
 * NOTE: The (indicator, indicatorType) index is NON-UNIQUE (spec: no unique
 * index unless explicitly approved). The service enforces the upsert logic;
 * multiple documents for the same canonical indicator are therefore possible if
 * the service is bypassed (e.g. direct DB write) but not through this service.
 *
 * Audit:
 *   THREAT_CREATED — new indicator created
 *   THREAT_UPDATED — existing indicator updated
 *   THREAT_DISABLED — indicator status set to INACTIVE (soft-delete)
 *
 * ADMIN authorization is enforced at the route layer (adminRoutes.js applies
 * authenticate + requireAdmin on every /api/admin/* route). The service layer
 * accepts the acting admin's ID as a parameter and never reads req directly.
 */

const mongoose = require('mongoose');
const ThreatIndicator = require('../models/ThreatIndicator');
const AuditEvent = require('../models/AuditEvent');
const { canonicalizeIndicator } = require('./indicatorCanonicalizer');
const { CONFIRMED_THREAT_GATE } = require('../models/constants');

// ── Validation error ───────────────────────────────────────────────────────────

class ValidationError extends Error {
  constructor(message, field) {
    super(message);
    this.name = 'ValidationError';
    this.statusCode = 400;
    this.field = field || null;
  }
}

class NotFoundError extends Error {
  constructor(message = 'Threat indicator not found.') {
    super(message);
    this.name = 'NotFoundError';
    this.statusCode = 404;
  }
}

// ── Audit helper ───────────────────────────────────────────────────────────────

async function _audit(actorId, action, targetId, metadata) {
  try {
    await AuditEvent.create({
      actorId,
      action,
      targetType: 'ThreatIndicator',
      targetId,
      result: 'SUCCESS',
      metadata,
    });
  } catch (err) {
    console.error('[audit] Failed to record threat event:', err.name || 'Error');
  }
}

// ── Required field list for creation ──────────────────────────────────────────

const REQUIRED_CREATE_FIELDS = ['indicator', 'indicatorType', 'provenance', 'verification', 'confidence', 'status'];
const ALLOWED_OPT_FIELDS     = ['description', 'firstSeenAt', 'lastSeenAt', 'expiresAt', 'reviewAt'];

// ── Public API ─────────────────────────────────────────────────────────────────

/**
 * Look up all active indicators matching a canonical indicator value and type.
 * Used by the risk engine (Task 7) to check incoming scan payloads.
 *
 * @param {string} indicatorType
 * @param {string} raw           - raw (uncanonicalized) value
 * @returns {{ found: boolean, indicators: ThreatIndicator[], canonicalResult }}
 */
async function lookupIndicator(indicatorType, raw) {
  const canonResult = canonicalizeIndicator(indicatorType, raw);
  if (!canonResult.ok) {
    return { found: false, indicators: [], canonicalResult: canonResult };
  }

  const indicators = await ThreatIndicator.find({
    indicator:     canonResult.canonical,
    indicatorType,
    status: 'ACTIVE',
  }).lean();

  return {
    found: indicators.length > 0,
    indicators,
    canonicalResult: canonResult,
  };
}

/**
 * Look up matching CONFIRMED_THREAT-eligible indicators only.
 * An indicator qualifies only when verification=VERIFIED, confidence=HIGH, status=ACTIVE.
 */
async function lookupConfirmedThreatIndicators(indicatorType, raw) {
  const canonResult = canonicalizeIndicator(indicatorType, raw);
  if (!canonResult.ok) {
    return { found: false, indicators: [], canonicalResult: canonResult };
  }

  const indicators = await ThreatIndicator.find({
    indicator:    canonResult.canonical,
    indicatorType,
    ...CONFIRMED_THREAT_GATE,  // verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE'
  }).lean();

  return {
    found: indicators.length > 0,
    indicators,
    canonicalResult: canonResult,
  };
}

/**
 * List all threat indicators with optional filters.
 * Admin-only. Returns paginated results.
 *
 * @param {object} filters - { indicatorType?, status?, page?, limit? }
 */
async function listIndicators(filters = {}) {
  const query = {};
  if (filters.indicatorType) query.indicatorType = filters.indicatorType;
  if (filters.status)        query.status = filters.status;

  const page  = Math.max(1, parseInt(filters.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(filters.limit, 10) || 20));
  const skip  = (page - 1) * limit;

  const [total, items] = await Promise.all([
    ThreatIndicator.countDocuments(query),
    ThreatIndicator.find(query).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
  ]);

  return { total, page, limit, items };
}

/**
 * Get a single threat indicator by ID. Admin-only.
 */
async function getIndicatorById(id) {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new ValidationError('Invalid indicator ID format', 'id');
  }
  const doc = await ThreatIndicator.findById(id).lean();
  if (!doc) throw new NotFoundError();
  return doc;
}

/**
 * Create or update a threat indicator.
 *
 * Duplicate handling:
 *   1. Canonicalize the indicator value.
 *   2. findOne({ indicator: canonical, indicatorType }) — first match.
 *   3. If found: update mutable fields + updatedBy + updatedAt + audit THREAT_UPDATED.
 *   4. If not found: create new + audit THREAT_CREATED.
 *
 * @param {object} data      - raw indicator data from the request body
 * @param {ObjectId} actorId - the authenticated admin's _id
 * @returns {{ indicator: ThreatIndicator, created: boolean }}
 */
async function upsertIndicator(data, actorId) {
  // ── 1. Validate required fields ────────────────────────────────────────────
  for (const f of REQUIRED_CREATE_FIELDS) {
    if (!data[f] || (typeof data[f] === 'string' && !data[f].trim())) {
      throw new ValidationError(`Missing required field: ${f}`, f);
    }
  }

  const { indicatorType, provenance, verification, confidence, status, description } = data;

  // ── 2. Validate enums ──────────────────────────────────────────────────────
  const { INDICATOR_TYPES, VERIFICATIONS, CONFIDENCES, INDICATOR_STATUSES } = require('../models/constants');
  if (!INDICATOR_TYPES.includes(indicatorType)) {
    throw new ValidationError(`Invalid indicatorType: ${indicatorType}`, 'indicatorType');
  }
  if (!VERIFICATIONS.includes(verification)) {
    throw new ValidationError(`Invalid verification: ${verification}`, 'verification');
  }
  if (!CONFIDENCES.includes(confidence)) {
    throw new ValidationError(`Invalid confidence: ${confidence}`, 'confidence');
  }
  if (!INDICATOR_STATUSES.includes(status)) {
    throw new ValidationError(`Invalid status: ${status}`, 'status');
  }

  // ── 3. Canonicalize ────────────────────────────────────────────────────────
  const canonResult = canonicalizeIndicator(indicatorType, data.indicator);
  if (!canonResult.ok) {
    throw new ValidationError(`Cannot canonicalize indicator: ${canonResult.reason}`, 'indicator');
  }
  const { canonical } = canonResult;

  // ── 4. Build optional fields ───────────────────────────────────────────────
  const optionals = {};
  for (const f of ALLOWED_OPT_FIELDS) {
    if (data[f] !== undefined) {
      if (f.endsWith('At') && data[f] !== null) {
        const d = new Date(data[f]);
        if (isNaN(d.getTime())) throw new ValidationError(`${f} is not a valid date`, f);
        optionals[f] = d;
      } else {
        optionals[f] = data[f];
      }
    }
  }

  // ── 5. Upsert: findOne → update or create ──────────────────────────────────
  const existing = await ThreatIndicator.findOne({ indicator: canonical, indicatorType });

  if (existing) {
    // Update mutable fields. indicator and indicatorType are never changed
    // (they define identity). createdAt is immutable.
    const updates = {
      provenance,
      verification,
      confidence,
      status,
      updatedBy: actorId,
      updatedAt: new Date(),
      ...optionals,
    };
    if (description !== undefined) updates.description = description;

    Object.assign(existing, updates);
    await existing.save();

    await _audit(actorId, 'THREAT_UPDATED', existing._id, {
      indicatorType,
      canonical,
      verification,
      confidence,
      status,
    });

    return { indicator: existing, created: false };
  }

  // Create new.
  const doc = await ThreatIndicator.create({
    indicator: canonical,
    indicatorType,
    provenance,
    verification,
    confidence,
    status,
    description,
    createdBy: actorId,
    updatedBy: actorId,
    ...optionals,
  });

  await _audit(actorId, 'THREAT_CREATED', doc._id, {
    indicatorType,
    canonical,
    verification,
    confidence,
    status,
  });

  return { indicator: doc, created: true };
}

/**
 * Update mutable fields on an existing indicator by ID.
 * Does NOT allow changing indicator value or indicatorType (identity fields).
 * Admin-only.
 *
 * @param {string} id
 * @param {object} updates  - partial update (provenance, verification, confidence, status, description, dates)
 * @param {ObjectId} actorId
 */
async function updateIndicator(id, updates, actorId) {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new ValidationError('Invalid indicator ID format', 'id');
  }

  const doc = await ThreatIndicator.findById(id);
  if (!doc) throw new NotFoundError();

  const { VERIFICATIONS, CONFIDENCES, INDICATOR_STATUSES } = require('../models/constants');

  // Reject attempts to change identity fields.
  if (updates.indicator !== undefined || updates.indicatorType !== undefined) {
    throw new ValidationError(
      'indicator and indicatorType are identity fields and cannot be changed via PATCH. ' +
      'Create a new indicator if the value has changed.',
      'indicator'
    );
  }

  const MUTABLE = ['provenance', 'verification', 'confidence', 'status', 'description',
                   'firstSeenAt', 'lastSeenAt', 'expiresAt', 'reviewAt'];
  const ENUM_CHECKS = {
    verification: VERIFICATIONS,
    confidence:   CONFIDENCES,
    status:       INDICATOR_STATUSES,
  };

  for (const [key, val] of Object.entries(updates)) {
    if (!MUTABLE.includes(key)) {
      throw new ValidationError(`Field "${key}" is not patchable`, key);
    }
    if (ENUM_CHECKS[key] && !ENUM_CHECKS[key].includes(val)) {
      throw new ValidationError(`Invalid value for ${key}: ${val}`, key);
    }
    if (key.endsWith('At') && val !== null && val !== undefined) {
      const d = new Date(val);
      if (isNaN(d.getTime())) throw new ValidationError(`${key} is not a valid date`, key);
      doc[key] = d;
    } else {
      doc[key] = val;
    }
  }

  doc.updatedBy = actorId;
  doc.updatedAt = new Date();
  await doc.save();

  await _audit(actorId, 'THREAT_UPDATED', doc._id, {
    updatedFields: Object.keys(updates),
    indicatorType: doc.indicatorType,
  });

  return doc;
}

/**
 * Disable a threat indicator (set status to INACTIVE). Soft-delete only.
 * Admin-only. Audited as THREAT_DISABLED.
 *
 * @param {string} id
 * @param {ObjectId} actorId
 */
async function disableIndicator(id, actorId) {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new ValidationError('Invalid indicator ID format', 'id');
  }

  const doc = await ThreatIndicator.findById(id);
  if (!doc) throw new NotFoundError();

  if (doc.status === 'INACTIVE') {
    // Idempotent — already disabled.
    return doc;
  }

  // Capture BEFORE mutating, otherwise the audit record would always say INACTIVE.
  const previousStatus = doc.status;

  doc.status    = 'INACTIVE';
  doc.updatedBy = actorId;
  doc.updatedAt = new Date();
  await doc.save();

  await _audit(actorId, 'THREAT_DISABLED', doc._id, {
    indicatorType: doc.indicatorType,
    indicator: doc.indicator,
    previousStatus,
  });

  return doc;
}

module.exports = {
  lookupIndicator,
  lookupConfirmedThreatIndicators,
  listIndicators,
  getIndicatorById,
  upsertIndicator,
  updateIndicator,
  disableIndicator,
  ValidationError,
  NotFoundError,
};

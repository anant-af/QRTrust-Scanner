'use strict';

/**
 * Audit Service — read-only access to the append-only audit log.
 *
 * The audit log is APPEND-ONLY (enforced by Mongoose middleware in AuditEvent.js).
 * This service only reads. There are no update or delete operations here.
 *
 * NOT cryptographically immutable. Anyone with direct database access can still
 * modify records. The append-only guarantee is an application-layer convention.
 *
 * Available filters:
 *  - action:     filter by AUDIT_ACTIONS enum value
 *  - actorId:    filter by admin ObjectId (use 'null' string to query system events)
 *  - targetType: filter by targetType string
 *  - result:     filter by 'SUCCESS' | 'FAILURE'
 *  - from / to:  ISO 8601 date range on createdAt
 *  - page / limit: pagination
 */

const mongoose = require('mongoose');
const AuditEvent = require('../models/AuditEvent');
const { AUDIT_ACTIONS, AUDIT_RESULTS } = require('../models/constants');

// ── Error classes ──────────────────────────────────────────────────────────────

class ValidationError extends Error {
  constructor(message, field) {
    super(message);
    this.name  = 'ValidationError';
    this.statusCode = 400;
    this.field = field || null;
  }
}

// ── Public API ─────────────────────────────────────────────────────────────────

/**
 * List audit events with optional filters. Admin-only.
 *
 * @param {object} filters
 * @returns {{ total, page, limit, items }}
 */
async function listAuditEvents(filters = {}) {
  const query = {};

  // ── Filter: action ────────────────────────────────────────────────────────
  if (filters.action) {
    if (!AUDIT_ACTIONS.includes(filters.action)) {
      throw new ValidationError(
        `Invalid action filter. Must be one of: ${AUDIT_ACTIONS.join(', ')}`,
        'action'
      );
    }
    query.action = filters.action;
  }

  // ── Filter: actorId ───────────────────────────────────────────────────────
  // Pass 'null' string to query system events (actorId = null).
  if (filters.actorId !== undefined && filters.actorId !== '') {
    if (filters.actorId === 'null') {
      query.actorId = null;
    } else {
      if (!mongoose.Types.ObjectId.isValid(filters.actorId)) {
        throw new ValidationError('actorId must be a valid ObjectId or "null"', 'actorId');
      }
      query.actorId = new mongoose.Types.ObjectId(filters.actorId);
    }
  }

  // ── Filter: targetType ────────────────────────────────────────────────────
  if (filters.targetType) {
    query.targetType = filters.targetType;
  }

  // ── Filter: result ────────────────────────────────────────────────────────
  if (filters.result) {
    if (!AUDIT_RESULTS.includes(filters.result)) {
      throw new ValidationError(
        `Invalid result filter. Must be one of: ${AUDIT_RESULTS.join(', ')}`,
        'result'
      );
    }
    query.result = filters.result;
  }

  // ── Filter: date range (createdAt) ────────────────────────────────────────
  const dateFilter = {};
  if (filters.from) {
    const d = new Date(filters.from);
    if (isNaN(d.getTime())) throw new ValidationError('from must be a valid ISO 8601 date', 'from');
    dateFilter.$gte = d;
  }
  if (filters.to) {
    const d = new Date(filters.to);
    if (isNaN(d.getTime())) throw new ValidationError('to must be a valid ISO 8601 date', 'to');
    dateFilter.$lte = d;
  }
  if (Object.keys(dateFilter).length > 0) {
    query.createdAt = mongoose.trusted(dateFilter);
  }

  // ── Pagination ────────────────────────────────────────────────────────────
  const page  = Math.max(1, parseInt(filters.page, 10)  || 1);
  const limit = Math.min(100, Math.max(1, parseInt(filters.limit, 10) || 20));
  const skip  = (page - 1) * limit;

  const [total, items] = await Promise.all([
    AuditEvent.countDocuments(query),
    AuditEvent.find(query)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .lean(),
  ]);

  return { total, page, limit, items };
}

/**
 * Get a single audit event by ID. Admin-only.
 */
async function getAuditEventById(id) {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new ValidationError('Invalid audit event ID format', 'id');
  }
  const doc = await AuditEvent.findById(id).lean();
  if (!doc) {
    const err = new Error('Audit event not found.');
    err.name = 'NotFoundError';
    err.statusCode = 404;
    throw err;
  }
  return doc;
}

module.exports = {
  listAuditEvents,
  getAuditEventById,
  ValidationError,
};

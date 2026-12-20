'use strict';

/**
 * Admin controller — HTTP handlers for the admin-only API surface:
 *   /api/admin/threats/*  (threat indicators / blacklist management)
 *   /api/admin/audit/*    (read-only audit log)
 *
 * Authorization is enforced at the router level (adminRoutes.js applies
 * authenticate + requireAdmin). This controller only handles HTTP parsing and
 * delegates all business logic to threatService / auditService.
 *
 * (Consolidated from the former threatController.js and auditController.js.)
 * Admin scan listing lives in scanController.listScans and admin report
 * moderation in reportController, both mounted by adminRoutes.js.
 */

const threatService = require('../services/threatService');
const auditService = require('../services/auditService');

// ════════════════════════════ Threat indicators ═══════════════════════════════

// ── Helpers ────────────────────────────────────────────────────────────────────

function handleThreatError(res, err) {
  if (err.name === 'ValidationError') {
    return res.status(400).json({
      error: { code: 'VALIDATION_ERROR', message: err.message, field: err.field || undefined },
    });
  }
  if (err.name === 'NotFoundError') {
    return res.status(404).json({
      error: { code: 'NOT_FOUND', message: err.message },
    });
  }
  // Mongoose validation errors
  if (err.name === 'ValidationError' || err.errors) {
    return res.status(400).json({
      error: { code: 'VALIDATION_ERROR', message: err.message },
    });
  }
  console.error('[threatController]', err.name || 'Error', err.code || '');
  return res.status(500).json({
    error: { code: 'INTERNAL_ERROR', message: 'An internal error occurred.' },
  });
}

// ── GET /api/admin/threats ─────────────────────────────────────────────────────

async function listIndicators(req, res) {
  try {
    const filters = {
      indicatorType: req.query.indicatorType,
      status:        req.query.status,
      page:          req.query.page,
      limit:         req.query.limit,
    };
    const result = await threatService.listIndicators(filters);
    return res.status(200).json(result);
  } catch (err) {
    return handleThreatError(res, err);
  }
}

// ── POST /api/admin/threats ────────────────────────────────────────────────────

async function upsertIndicator(req, res) {
  try {
    const actorId = req.admin._id;
    const { indicator, created } = await threatService.upsertIndicator(req.body, actorId);
    return res.status(created ? 201 : 200).json({ indicator });
  } catch (err) {
    return handleThreatError(res, err);
  }
}

// ── GET /api/admin/threats/:id ─────────────────────────────────────────────────

async function getIndicator(req, res) {
  try {
    const doc = await threatService.getIndicatorById(req.params.id);
    return res.status(200).json({ indicator: doc });
  } catch (err) {
    return handleThreatError(res, err);
  }
}

// ── PATCH /api/admin/threats/:id ───────────────────────────────────────────────

async function updateIndicator(req, res) {
  try {
    const actorId = req.admin._id;
    const doc = await threatService.updateIndicator(req.params.id, req.body, actorId);
    return res.status(200).json({ indicator: doc });
  } catch (err) {
    return handleThreatError(res, err);
  }
}

// ── DELETE /api/admin/threats/:id (soft-disable) ───────────────────────────────

async function disableIndicator(req, res) {
  try {
    const actorId = req.admin._id;
    const doc = await threatService.disableIndicator(req.params.id, actorId);
    return res.status(200).json({ indicator: doc });
  } catch (err) {
    return handleThreatError(res, err);
  }
}

// ════════════════════════════ Audit log (read-only) ═══════════════════════════

function handleAuditError(res, err) {
  if (err.name === 'ValidationError') {
    return res.status(400).json({
      error: {
        code:    'VALIDATION_ERROR',
        message: err.message,
        ...(err.field ? { field: err.field } : {}),
      },
    });
  }
  if (err.name === 'NotFoundError') {
    return res.status(404).json({
      error: { code: 'NOT_FOUND', message: err.message },
    });
  }
  console.error('[auditController]', err.name || 'Error', err.code || '');
  return res.status(500).json({
    error: { code: 'INTERNAL_ERROR', message: 'An internal error occurred.' },
  });
}

// ── GET /api/admin/audit ───────────────────────────────────────────────────────

async function listAuditEvents(req, res) {
  try {
    const filters = {
      action:     req.query.action,
      actorId:    req.query.actorId,
      targetType: req.query.targetType,
      result:     req.query.result,
      from:       req.query.from,
      to:         req.query.to,
      page:       req.query.page,
      limit:      req.query.limit,
    };
    const result = await auditService.listAuditEvents(filters);
    return res.status(200).json(result);
  } catch (err) {
    return handleAuditError(res, err);
  }
}

// ── GET /api/admin/audit/:id ──────────────────────────────────────────────────

async function getAuditEvent(req, res) {
  try {
    const doc = await auditService.getAuditEventById(req.params.id);
    return res.status(200).json({ auditEvent: doc });
  } catch (err) {
    return handleAuditError(res, err);
  }
}

module.exports = {
  // threats
  listIndicators,
  upsertIndicator,
  getIndicator,
  updateIndicator,
  disableIndicator,
  // audit
  listAuditEvents,
  getAuditEvent,
};

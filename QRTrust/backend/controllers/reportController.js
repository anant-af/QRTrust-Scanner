'use strict';

/**
 * Report controller — HTTP handlers for report endpoints.
 *
 * POST /api/reports          — public (anonymous), handled here
 * GET  /api/admin/reports    — admin only (auth enforced at router level)
 * PATCH /api/admin/reports/:id — admin only (auth enforced at router level)
 *
 * Privacy: this controller NEVER reads req.ip, req.socket, req.headers['x-forwarded-for'],
 * or any network-identity field. No identity information is passed to the service.
 */

const reportService = require('../services/reportService');

// ── Error helper ───────────────────────────────────────────────────────────────

function handleError(res, err) {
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
  // Mongoose validation errors
  if (err.errors) {
    return res.status(400).json({
      error: { code: 'VALIDATION_ERROR', message: err.message },
    });
  }
  console.error('[reportController]', err.name || 'Error', err.code || '');
  return res.status(500).json({
    error: { code: 'INTERNAL_ERROR', message: 'An internal error occurred.' },
  });
}

// ── POST /api/reports — anonymous submission ───────────────────────────────────

async function submitReport(req, res) {
  try {
    // Only pass the body — no req.ip, no req.headers, no identity.
    const report = await reportService.submitReport(req.body);
    return res.status(201).json({ report });
  } catch (err) {
    return handleError(res, err);
  }
}

// ── GET /api/admin/reports ─────────────────────────────────────────────────────

async function listReports(req, res) {
  try {
    const filters = {
      status: req.query.status,
      page:   req.query.page,
      limit:  req.query.limit,
    };
    const result = await reportService.listReports(filters);
    return res.status(200).json(result);
  } catch (err) {
    return handleError(res, err);
  }
}

// ── GET /api/admin/reports/:id ─────────────────────────────────────────────────

async function getReport(req, res) {
  try {
    const doc = await reportService.getReportById(req.params.id);
    return res.status(200).json({ report: doc });
  } catch (err) {
    return handleError(res, err);
  }
}

// ── PATCH /api/admin/reports/:id ──────────────────────────────────────────────
async function reviewReport(req, res) {
  try {
    const actorId = req.admin ? req.admin._id : null;
    const doc = await reportService.reviewReport(req.params.id, req.body, actorId);
    return res.status(200).json({ report: doc });
  } catch (err) {
    return handleError(res, err);
  }
}

// ── POST /api/admin/reports/:id/action ────────────────────────────────────────
async function performReportAction(req, res) {
  try {
    const actorId = req.admin ? req.admin._id : null;
    const { action } = req.body || {};
    const result = await reportService.performReportAction(req.params.id, action, actorId);
    return res.status(200).json(result);
  } catch (err) {
    return handleError(res, err);
  }
}

module.exports = { submitReport, listReports, getReport, reviewReport, performReportAction };

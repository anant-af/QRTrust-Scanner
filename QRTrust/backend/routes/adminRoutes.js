'use strict';

const express = require('express');
const scanCtrl    = require('../controllers/scanController');
const { authenticate }   = require('../middleware/authMiddleware');
const { requireAdmin }   = require('../middleware/roleMiddleware');
const threatCtrl  = require('../controllers/adminController');
const reportCtrl  = require('../controllers/reportController');
const auditCtrl   = require('../controllers/adminController');
const {
  adminMutationRateLimit,
  adminReadRateLimit,
}                 = require('../middleware/rateLimitMiddleware');
const {
  threatBody,
  reportReviewBody,
  adminMutationBody,
}                 = require('../middleware/validationMiddleware');

const router = express.Router();

// All /api/admin/* routes require authentication + ADMIN authorization.
// Applied at the router level — every route added here is automatically protected.
router.use(authenticate);
router.use(requireAdmin);

// ── Scans (read-only, full view) ───────────────────────────────────────────────
router.get('/scans', adminReadRateLimit, scanCtrl.listScans);

// ── Audit log (Task 10) — read-only ──────────────────────────────────────────
router.get('/audit',     adminReadRateLimit, auditCtrl.listAuditEvents);
router.get('/audit/:id', adminReadRateLimit, auditCtrl.getAuditEvent);

// ── Report management (Task 9) ────────────────────────────────────────────────
// Reads: 120 req/min; review (mutation): 60 req/min + 512 B body.
router.get('/reports',        adminReadRateLimit,     reportCtrl.listReports);
router.get('/reports/:id',    adminReadRateLimit,     reportCtrl.getReport);
router.patch('/reports/:id',  adminMutationRateLimit, reportReviewBody, reportCtrl.reviewReport);
router.post('/reports/:id/action', adminMutationRateLimit, reportReviewBody, reportCtrl.performReportAction);

// ── Threat indicator management (Task 6) ──────────────────────────────────────
// Reads: 120 req/min; mutations: 60 req/min + 2 KB body.
router.get('/threats',          adminReadRateLimit,     threatCtrl.listIndicators);
router.post('/threats',         adminMutationRateLimit, threatBody,        threatCtrl.upsertIndicator);
router.get('/threats/:id',      adminReadRateLimit,     threatCtrl.getIndicator);
router.patch('/threats/:id',    adminMutationRateLimit, adminMutationBody, threatCtrl.updateIndicator);
router.delete('/threats/:id',   adminMutationRateLimit, threatCtrl.disableIndicator);

module.exports = router;

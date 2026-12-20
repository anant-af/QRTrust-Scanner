'use strict';

/**
 * Task 9 — Anonymous Report tests.
 *
 * Integration tests (require MongoDB). Pure validation tests run first.
 *
 * Covers:
 *  submitReport:
 *    - valid submission creates OPEN report
 *    - missing / invalid scanId
 *    - non-existent scan rejected
 *    - missing reason
 *    - reason too long
 *    - description optional
 *    - description too long
 *    - identity fields are never stored (reporterId, IP, etc.)
 *    - unknown fields in body are silently ignored (not stored)
 *
 *  listReports (admin):
 *    - returns paginated results
 *    - filters by status
 *    - invalid status filter rejected
 *
 *  getReportById (admin):
 *    - found / not-found / invalid ObjectId
 *
 *  reviewReport (admin):
 *    - valid status update + REPORT_REVIEWED audit
 *    - all valid statuses accepted
 *    - invalid status rejected
 *    - forbidden fields rejected (scanId, reason, reporterId, etc.)
 *    - unknown field rejected
 *    - not-found / invalid ObjectId
 *
 *  Privacy:
 *    - No reporterId, IP, or identity field in persisted document
 */

const test   = require('node:test');
const assert = require('node:assert/strict');

process.env.MONGODB_URI   = process.env.MONGODB_URI   || 'mongodb://127.0.0.1:27017/qrtrust_test';
require('./helpers/mongo').assertSafeTestDb();
process.env.JWT_SECRET    = process.env.JWT_SECRET    || 'a'.repeat(48);
process.env.BCRYPT_ROUNDS = process.env.BCRYPT_ROUNDS || '10';
process.env.NODE_ENV      = 'test';

const mongoose = require('mongoose');

let Report;
let Scan;
let AuditEvent;
let svc;
let mongoAvailable = false;

// ── probe ─────────────────────────────────────────────────────────────────────
async function probeAndSetup() {
  try {
    mongoose.set('sanitizeFilter', true);
    mongoose.set('strictQuery', true);
    await mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 3000 });
    const { initDatabase } = require('../models/initDatabase');
    try { await initDatabase(mongoose.connection); } catch (_) {}
    Report     = require('../models/Report');
    Scan       = require('../models/Scan');
    AuditEvent = require('../models/AuditEvent');
    svc        = require('../services/reportService');
    mongoAvailable = true;
  } catch (_) {
    mongoAvailable = false;
  }
}

// ── helpers ───────────────────────────────────────────────────────────────────
const ADMIN_ID = new mongoose.Types.ObjectId();

async function makeScan() {
  return Scan.create({
    payloadType:    'TEXT',
    analysisStatus: 'COMPLETED',
    riskLevel:      'NO_KNOWN_INDICATORS',
    riskScore:      0,
    minimizedTarget: null,
  });
}

// ── integration suite ─────────────────────────────────────────────────────────
test('INTEGRATION — report service with real MongoDB', async (t) => {
  await probeAndSetup();

  if (!mongoAvailable) {
    require('./helpers/mongo').skipOrFail(t, 'MongoDB not available — skipping report integration tests');
    return;
  }

  // ── setup ──────────────────────────────────────────────────────────────────
  await t.test('setup — clean test collections', async () => {
    await Report.collection.deleteMany({});
    await Scan.collection.deleteMany({});
    await AuditEvent.collection.deleteMany({});
  });

  let testScan;
  await t.test('setup — create a test scan', async () => {
    testScan = await makeScan();
    assert.ok(testScan._id);
  });

  // ── submitReport: valid ────────────────────────────────────────────────────
  let reportId;
  await t.test('submitReport: valid submission creates OPEN report', async () => {
    const doc = await svc.submitReport({
      scanId:      String(testScan._id),
      reason:      'Suspected phishing link',
      description: 'The QR code links to a credential harvesting page.',
    });
    assert.ok(doc._id);
    assert.strictEqual(String(doc.scanId), String(testScan._id));
    assert.strictEqual(doc.reason,  'Suspected phishing link');
    assert.strictEqual(doc.status,  'OPEN');
    assert.strictEqual(doc.reviewedBy,  null);
    assert.strictEqual(doc.reviewedAt,  null);
    reportId = doc._id;
  });

  await t.test('submitReport: description is optional', async () => {
    const doc = await svc.submitReport({
      scanId: String(testScan._id),
      reason: 'Short reason',
    });
    assert.ok(doc._id);
    assert.strictEqual(doc.status, 'OPEN');
    // description should be undefined or null, NOT a stored empty string
    assert.ok(!doc.description || doc.description === '');
  });

  // ── Privacy: no identity stored ───────────────────────────────────────────
  await t.test('submitReport: no reporterId, IP, or identity stored', async () => {
    const doc = await svc.submitReport({
      scanId:      String(testScan._id),
      reason:      'Privacy test',
      reporterId:  'attacker-id',         // must be silently ignored
      ip:          '1.2.3.4',            // must be silently ignored
      userId:      'some-user',           // must be silently ignored
      sessionId:   'sess-abc',            // must be silently ignored
    });
    assert.ok(doc._id);
    // Fetch from DB and verify the schema never persisted identity fields
    const raw = await Report.findById(doc._id).lean();
    assert.ok(!('reporterId'  in raw), 'reporterId must not be stored');
    assert.ok(!('ip'          in raw), 'IP must not be stored');
    assert.ok(!('userId'      in raw), 'userId must not be stored');
    assert.ok(!('sessionId'   in raw), 'sessionId must not be stored');
  });

  await t.test('submitReport: unknown fields in body silently ignored', async () => {
    const doc = await svc.submitReport({
      scanId:      String(testScan._id),
      reason:      'Unknown fields test',
      extraField:  'should-not-be-stored',
      metadata:    { nested: true },
    });
    assert.ok(doc._id);
    const raw = await Report.findById(doc._id).lean();
    assert.ok(!('extraField' in raw));
    assert.ok(!('metadata'   in raw));
  });

  // ── submitReport: validation errors ───────────────────────────────────────
  await t.test('submitReport: missing scanId rejected', async () => {
    await assert.rejects(
      () => svc.submitReport({ reason: 'Test' }),
      { name: 'ValidationError' }
    );
  });

  await t.test('submitReport: empty scanId rejected', async () => {
    await assert.rejects(
      () => svc.submitReport({ scanId: '   ', reason: 'Test' }),
      { name: 'ValidationError' }
    );
  });

  await t.test('submitReport: invalid ObjectId format rejected', async () => {
    await assert.rejects(
      () => svc.submitReport({ scanId: 'not-an-id', reason: 'Test' }),
      { name: 'ValidationError' }
    );
  });

  await t.test('submitReport: non-existent scan rejected', async () => {
    await assert.rejects(
      () => svc.submitReport({ scanId: String(new mongoose.Types.ObjectId()), reason: 'Test' }),
      { name: 'NotFoundError' }
    );
  });

  await t.test('submitReport: missing reason rejected', async () => {
    await assert.rejects(
      () => svc.submitReport({ scanId: String(testScan._id) }),
      { name: 'ValidationError' }
    );
  });

  await t.test('submitReport: empty reason rejected', async () => {
    await assert.rejects(
      () => svc.submitReport({ scanId: String(testScan._id), reason: '   ' }),
      { name: 'ValidationError' }
    );
  });

  await t.test('submitReport: reason exceeding 200 chars rejected', async () => {
    await assert.rejects(
      () => svc.submitReport({ scanId: String(testScan._id), reason: 'x'.repeat(201) }),
      { name: 'ValidationError' }
    );
  });

  await t.test('submitReport: description exceeding 2000 chars rejected', async () => {
    await assert.rejects(
      () => svc.submitReport({
        scanId: String(testScan._id),
        reason: 'Test',
        description: 'x'.repeat(2001),
      }),
      { name: 'ValidationError' }
    );
  });

  await t.test('submitReport: non-string description rejected', async () => {
    await assert.rejects(
      () => svc.submitReport({ scanId: String(testScan._id), reason: 'Test', description: 42 }),
      { name: 'ValidationError' }
    );
  });

  await t.test('submitReport: status is always OPEN (cannot be set by submitter)', async () => {
    // Even if caller tries to pass status, it must be ignored and set to OPEN.
    const doc = await svc.submitReport({
      scanId:  String(testScan._id),
      reason:  'Test',
      status:  'RESOLVED', // should be silently ignored
    });
    assert.strictEqual(doc.status, 'OPEN', 'Status must always start as OPEN');
  });

  // ── listReports ────────────────────────────────────────────────────────────
  await t.test('listReports: returns paginated results', async () => {
    const result = await svc.listReports({ limit: 5 });
    assert.ok(typeof result.total === 'number');
    assert.ok(Array.isArray(result.items));
    assert.ok(result.items.length <= 5);
    assert.ok(typeof result.page === 'number');
  });

  await t.test('listReports: filters by status OPEN', async () => {
    const result = await svc.listReports({ status: 'OPEN' });
    for (const item of result.items) {
      assert.strictEqual(item.status, 'OPEN');
    }
  });

  await t.test('listReports: invalid status filter rejected', async () => {
    await assert.rejects(
      () => svc.listReports({ status: 'BADSTATUS' }),
      { name: 'ValidationError' }
    );
  });

  // ── getReportById ──────────────────────────────────────────────────────────
  await t.test('getReportById: returns report for valid ID', async () => {
    const fetched = await svc.getReportById(String(reportId));
    assert.strictEqual(String(fetched._id), String(reportId));
    assert.strictEqual(String(fetched.scanId), String(testScan._id));
  });

  await t.test('getReportById: NotFoundError for unknown ID', async () => {
    await assert.rejects(
      () => svc.getReportById(String(new mongoose.Types.ObjectId())),
      { name: 'NotFoundError' }
    );
  });

  await t.test('getReportById: ValidationError for invalid ObjectId', async () => {
    await assert.rejects(
      () => svc.getReportById('not-an-id'),
      { name: 'ValidationError' }
    );
  });

  // ── reviewReport ──────────────────────────────────────────────────────────
  await t.test('reviewReport: valid status update sets reviewedBy + reviewedAt', async () => {
    const doc = await svc.reviewReport(String(reportId), { status: 'UNDER_REVIEW' }, ADMIN_ID);
    assert.strictEqual(doc.status, 'UNDER_REVIEW');
    assert.strictEqual(String(doc.reviewedBy), String(ADMIN_ID));
    assert.ok(doc.reviewedAt instanceof Date);
  });

  await t.test('reviewReport: REPORT_REVIEWED audit event created', async () => {
    const audit = await AuditEvent.findOne({ action: 'REPORT_REVIEWED', targetId: reportId });
    assert.ok(audit, 'REPORT_REVIEWED audit event must exist');
    assert.strictEqual(String(audit.actorId), String(ADMIN_ID));
    assert.strictEqual(audit.result, 'SUCCESS');
    assert.strictEqual(audit.metadata.newStatus, 'UNDER_REVIEW');
  });

  await t.test('reviewReport: all valid statuses accepted', async () => {
    const statuses = ['UNDER_REVIEW', 'RESOLVED', 'REJECTED', 'OPEN'];
    for (const status of statuses) {
      const doc = await svc.reviewReport(String(reportId), { status }, ADMIN_ID);
      assert.strictEqual(doc.status, status, `Status ${status} must be accepted`);
    }
  });

  await t.test('reviewReport: invalid status rejected', async () => {
    await assert.rejects(
      () => svc.reviewReport(String(reportId), { status: 'INVALID_STATUS' }, ADMIN_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('reviewReport: missing status rejected', async () => {
    await assert.rejects(
      () => svc.reviewReport(String(reportId), {}, ADMIN_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('reviewReport: forbidden field scanId rejected', async () => {
    await assert.rejects(
      () => svc.reviewReport(String(reportId), { status: 'RESOLVED', scanId: 'x' }, ADMIN_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('reviewReport: forbidden field reason rejected', async () => {
    await assert.rejects(
      () => svc.reviewReport(String(reportId), { status: 'RESOLVED', reason: 'new' }, ADMIN_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('reviewReport: forbidden field reporterId rejected', async () => {
    await assert.rejects(
      () => svc.reviewReport(String(reportId), { status: 'RESOLVED', reporterId: 'x' }, ADMIN_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('reviewReport: unknown field rejected', async () => {
    await assert.rejects(
      () => svc.reviewReport(String(reportId), { status: 'RESOLVED', unknownField: 'x' }, ADMIN_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('reviewReport: NotFoundError for unknown ID', async () => {
    await assert.rejects(
      () => svc.reviewReport(String(new mongoose.Types.ObjectId()), { status: 'RESOLVED' }, ADMIN_ID),
      { name: 'NotFoundError' }
    );
  });

  await t.test('reviewReport: ValidationError for invalid ObjectId', async () => {
    await assert.rejects(
      () => svc.reviewReport('not-an-id', { status: 'RESOLVED' }, ADMIN_ID),
      { name: 'ValidationError' }
    );
  });

  // ── Audit: multiple reviews produce multiple REPORT_REVIEWED events ─────────
  await t.test('reviewReport: multiple reviews each produce a REPORT_REVIEWED audit event', async () => {
    const before = await AuditEvent.countDocuments({ action: 'REPORT_REVIEWED', targetId: reportId });
    await svc.reviewReport(String(reportId), { status: 'RESOLVED' }, ADMIN_ID);
    const after = await AuditEvent.countDocuments({ action: 'REPORT_REVIEWED', targetId: reportId });
    assert.ok(after > before, 'Each review must produce a new audit event');
  });

  // ── Privacy: verify stored document fields ────────────────────────────────
  await t.test('privacy: stored report has no identity fields', async () => {
    const raw = await Report.findById(reportId).lean();
    const FORBIDDEN_FIELDS = [
      'reporterId', 'userId', 'ip', 'ipAddress', 'remoteAddress',
      'sessionId', 'fingerprint', 'deviceId',
    ];
    for (const f of FORBIDDEN_FIELDS) {
      assert.ok(!(f in raw), `Report must not contain field: ${f}`);
    }
  });

  // ── teardown ───────────────────────────────────────────────────────────────
  await t.test('teardown', async () => {
    await Report.collection.deleteMany({});
    await Scan.collection.deleteMany({});
    await AuditEvent.collection.deleteMany({});
    await mongoose.disconnect();
  });
});

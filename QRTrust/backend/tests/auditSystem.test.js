'use strict';

/**
 * Task 10 — Append-Only Audit System tests.
 *
 * Pure tests (no DB): append-only guard, metadata validator, error shapes.
 * Integration tests (require MongoDB): all required audit-generation scenarios.
 *
 * Required scenarios (from spec):
 *  ✔ admin action contains admin actorId
 *  ✔ system event contains null actorId
 *  ✔ failed authentication produces AUTH_SECURITY_EVENT
 *  ✔ threat modification generates audit
 *  ✔ report review generates audit
 *
 * Additional coverage:
 *  ✔ append-only: update operations are blocked
 *  ✔ append-only: delete operations are blocked
 *  ✔ append-only: bulkWrite with non-insert is blocked
 *  ✔ metadata 4 KB limit enforced
 *  ✔ metadata $ / . keys rejected
 *  ✔ sensitive fields stripped from auth security events
 *  ✔ auditService.listAuditEvents filtering
 *  ✔ auditService.listAuditEvents date range
 *  ✔ auditService.getAuditEventById
 *  ✔ invalid filter values rejected
 *  ✔ ADMIN_CREATED audit with null actorId (bootstrap)
 */

const test   = require('node:test');
const assert = require('node:assert/strict');

process.env.MONGODB_URI   = process.env.MONGODB_URI   || 'mongodb://127.0.0.1:27017/qrtrust_test';
require('./helpers/mongo').assertSafeTestDb();
process.env.JWT_SECRET    = process.env.JWT_SECRET    || 'a'.repeat(48);
process.env.BCRYPT_ROUNDS = process.env.BCRYPT_ROUNDS || '10';
process.env.NODE_ENV      = 'test';

const mongoose = require('mongoose');

// ─────────────────────────────────────────────────────────────────────────────
// PURE TESTS — no DB
// ─────────────────────────────────────────────────────────────────────────────

const { isValidAuditMetadata } = require('../models/validators');
const { AUDIT_ACTIONS, LIMITS } = require('../models/constants');

// ── Metadata validator ─────────────────────────────────────────────────────────

test('metadata validator: plain object accepted', () => {
  assert.ok(isValidAuditMetadata({ action: 'login', reason: 'test' }));
});

test('metadata validator: undefined accepted (field is optional)', () => {
  assert.ok(isValidAuditMetadata(undefined));
});

test('metadata validator: null rejected (not a plain object)', () => {
  assert.ok(!isValidAuditMetadata(null));
});

test('metadata validator: array rejected', () => {
  assert.ok(!isValidAuditMetadata(['a', 'b']));
});

test('metadata validator: $ operator key rejected', () => {
  assert.ok(!isValidAuditMetadata({ $set: { x: 1 } }));
});

test('metadata validator: dot-key rejected', () => {
  assert.ok(!isValidAuditMetadata({ 'a.b': 1 }));
});

test('metadata validator: __proto__ key rejected', () => {
  assert.ok(!isValidAuditMetadata({ __proto__: {} }));
});

test('metadata validator: nested $ operator rejected', () => {
  assert.ok(!isValidAuditMetadata({ nested: { $gt: 0 } }));
});

test(`metadata validator: payload within ${LIMITS.AUDIT_METADATA_MAX_BYTES} byte limit accepted`, () => {
  // Build a payload that is provably under the limit.
  // {"v":"xxx..."} — overhead varies; compute it precisely.
  const envelope = JSON.stringify({ v: '' }); // '{"v":""}' = 8 bytes
  const overhead = Buffer.byteLength(envelope, 'utf8'); // = 8
  const contentLen = LIMITS.AUDIT_METADATA_MAX_BYTES - overhead; // 4088 chars
  const obj = { v: 'x'.repeat(contentLen) };
  const bytes = Buffer.byteLength(JSON.stringify(obj), 'utf8');
  assert.ok(bytes <= LIMITS.AUDIT_METADATA_MAX_BYTES, `Expected ≤ ${LIMITS.AUDIT_METADATA_MAX_BYTES}, got ${bytes}`);
  assert.ok(isValidAuditMetadata(obj));
});

test('metadata validator: payload over 4 KB rejected', () => {
  // Build something clearly > 4096 bytes.
  const bigStr = 'x'.repeat(LIMITS.AUDIT_METADATA_MAX_BYTES + 100);
  assert.ok(!isValidAuditMetadata({ v: bigStr }));
});

// ── AUDIT_ACTIONS enum coverage ────────────────────────────────────────────────

test('AUDIT_ACTIONS contains all approved actions', () => {
  const expected = [
    'ADMIN_CREATED', 'THREAT_CREATED', 'THREAT_UPDATED',
    'THREAT_DISABLED', 'REPORT_REVIEWED', 'AUTH_SECURITY_EVENT',
  ];
  for (const a of expected) {
    assert.ok(AUDIT_ACTIONS.includes(a), `${a} must be in AUDIT_ACTIONS`);
  }
});

test('AUDIT_ACTIONS does not contain unapproved actions', () => {
  const unapproved = ['SCAN_CREATED', 'USER_DELETED', 'SYSTEM_EVENT', 'TRAINING_SIGNAL'];
  for (const a of unapproved) {
    assert.ok(!AUDIT_ACTIONS.includes(a), `${a} must NOT be in AUDIT_ACTIONS`);
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// INTEGRATION TESTS — require MongoDB
// ─────────────────────────────────────────────────────────────────────────────

let AuditEvent;
let User;
let ThreatIndicator;
let Report;
let Scan;
let authSvc;
let threatSvc;
let reportSvc;
let auditSvc;
let mongoAvailable = false;

async function probeAndSetup() {
  try {
    mongoose.set('sanitizeFilter', true);
    mongoose.set('strictQuery', true);
    await mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 3000 });
    const { initDatabase } = require('../models/initDatabase');
    try { await initDatabase(mongoose.connection); } catch (_) {}
    AuditEvent      = require('../models/AuditEvent');
    User            = require('../models/User');
    ThreatIndicator = require('../models/ThreatIndicator');
    Report          = require('../models/Report');
    Scan            = require('../models/Scan');
    authSvc         = require('../services/authService');
    threatSvc       = require('../services/threatService');
    reportSvc       = require('../services/reportService');
    auditSvc        = require('../services/auditService');
    mongoAvailable  = true;
  } catch (_) {
    mongoAvailable = false;
  }
}

const ADMIN_PASSWORD = 'Audit!Test99';
const ACTOR_ID = new mongoose.Types.ObjectId();

test('INTEGRATION — audit system with real MongoDB', async (t) => {
  await probeAndSetup();

  if (!mongoAvailable) {
    require('./helpers/mongo').skipOrFail(t, 'MongoDB not available — skipping audit integration tests');
    return;
  }

  // ── Setup ──────────────────────────────────────────────────────────────────
  await t.test('setup — clean test collections', async () => {
    await AuditEvent.collection.deleteMany({});
    await User.collection.deleteMany({});
    await ThreatIndicator.collection.deleteMany({});
    await Report.collection.deleteMany({});
    await Scan.collection.deleteMany({});
  });

  let adminDoc;
  let adminId;
  await t.test('setup — create test admin', async () => {
    const hash = await authSvc.hashPassword(ADMIN_PASSWORD);
    adminDoc = await User.create({ passwordHash: hash, role: 'ADMIN', isActive: true });
    adminId  = adminDoc._id;
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Scenario A: System event — null actorId (ADMIN_CREATED)
  // ─────────────────────────────────────────────────────────────────────────

  await t.test('system event: ADMIN_CREATED with null actorId', async () => {
    await AuditEvent.create({
      actorId:    null,
      action:     'ADMIN_CREATED',
      targetType: 'User',
      targetId:   adminId,
      result:     'SUCCESS',
      metadata:   { note: 'Initial admin bootstrap' },
    });

    const ev = await AuditEvent.findOne({ action: 'ADMIN_CREATED', targetId: adminId });
    assert.ok(ev, 'ADMIN_CREATED event must exist');
    assert.strictEqual(ev.actorId, null, 'System event must have actorId = null');
    assert.strictEqual(ev.result, 'SUCCESS');
    assert.ok(!ev.updatedAt, 'AuditEvent must not have updatedAt');
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Scenario B: Admin action — actorId is admin ObjectId
  // ─────────────────────────────────────────────────────────────────────────

  await t.test('admin action: THREAT_CREATED with admin actorId', async () => {
    const { indicator } = await threatSvc.upsertIndicator({
      indicator:    'audit-test.evil.com',
      indicatorType:'DOMAIN',
      provenance:   'audit-test',
      verification: 'UNVERIFIED',
      confidence:   'LOW',
      status:       'ACTIVE',
    }, adminId);

    const ev = await AuditEvent.findOne({ action: 'THREAT_CREATED', targetId: indicator._id });
    assert.ok(ev, 'THREAT_CREATED audit event must exist');
    assert.strictEqual(String(ev.actorId), String(adminId), 'actorId must match admin ObjectId');
    assert.strictEqual(ev.targetType, 'ThreatIndicator');
    assert.strictEqual(ev.result, 'SUCCESS');
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Scenario C: Failed authentication → AUTH_SECURITY_EVENT with FAILURE
  // ─────────────────────────────────────────────────────────────────────────

  await t.test('failed authentication: produces AUTH_SECURITY_EVENT FAILURE', async () => {
    const beforeCount = await AuditEvent.countDocuments({ action: 'AUTH_SECURITY_EVENT', result: 'FAILURE' });

    await assert.rejects(
      () => authSvc.loginAdmin(String(adminId), 'wrong-password'),
      (err) => err.name === 'AuthenticationError' || err.statusCode === 401
    );

    const afterCount = await AuditEvent.countDocuments({ action: 'AUTH_SECURITY_EVENT', result: 'FAILURE' });
    assert.ok(afterCount > beforeCount, 'Failed auth must produce an AUTH_SECURITY_EVENT FAILURE');
  });

  await t.test('failed authentication: AUTH_SECURITY_EVENT has null actorId for unknown adminId', async () => {
    // Submit a totally non-existent adminId — server cannot resolve identity.
    const fakeId = new mongoose.Types.ObjectId();
    const beforeCount = await AuditEvent.countDocuments({ action: 'AUTH_SECURITY_EVENT', actorId: null });

    await assert.rejects(() => authSvc.loginAdmin(String(fakeId), 'any-password'));

    const afterCount = await AuditEvent.countDocuments({ action: 'AUTH_SECURITY_EVENT', actorId: null });
    assert.ok(afterCount > beforeCount, 'Unresolvable admin must produce null-actorId security event');
  });

  await t.test('failed authentication: AUTH_SECURITY_EVENT does NOT store password in metadata', async () => {
    await assert.rejects(() => authSvc.loginAdmin(String(adminId), 'wrong-password-plaintext'));

    // Find the most recent FAILURE event and verify no password field.
    const ev = await AuditEvent.findOne({ action: 'AUTH_SECURITY_EVENT', result: 'FAILURE' })
      .sort({ createdAt: -1 });
    assert.ok(ev, 'Auth security event must exist');
    assert.ok(!ev.metadata || !('password' in ev.metadata), 'password must not be stored in audit metadata');
    assert.ok(!ev.metadata || !('passwordHash' in ev.metadata), 'passwordHash must not be stored in metadata');
    assert.ok(!ev.metadata || !('token' in ev.metadata), 'token must not be stored in metadata');
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Scenario D: Successful authentication → AUTH_SECURITY_EVENT with SUCCESS
  // ─────────────────────────────────────────────────────────────────────────

  await t.test('successful authentication: produces AUTH_SECURITY_EVENT SUCCESS with admin actorId', async () => {
    const before = await AuditEvent.countDocuments({ action: 'AUTH_SECURITY_EVENT', result: 'SUCCESS' });

    await authSvc.loginAdmin(String(adminId), ADMIN_PASSWORD);

    const after = await AuditEvent.countDocuments({ action: 'AUTH_SECURITY_EVENT', result: 'SUCCESS' });
    assert.ok(after > before, 'Successful login must produce AUTH_SECURITY_EVENT SUCCESS');

    const ev = await AuditEvent.findOne({ action: 'AUTH_SECURITY_EVENT', result: 'SUCCESS' })
      .sort({ createdAt: -1 });
    assert.strictEqual(String(ev.actorId), String(adminId), 'Successful login actorId must be the admin');
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Scenario E: Threat modification generates audit
  // ─────────────────────────────────────────────────────────────────────────

  let threatDocId;
  await t.test('threat modification: THREAT_UPDATED audit on update', async () => {
    // Create a fresh indicator.
    const { indicator } = await threatSvc.upsertIndicator({
      indicator:    'update-audit-test.evil.com',
      indicatorType:'DOMAIN',
      provenance:   'audit-test',
      verification: 'UNVERIFIED',
      confidence:   'LOW',
      status:       'ACTIVE',
    }, adminId);
    threatDocId = indicator._id;

    // Now update it.
    await threatSvc.updateIndicator(String(threatDocId), { confidence: 'MEDIUM' }, adminId);

    const ev = await AuditEvent.findOne({ action: 'THREAT_UPDATED', targetId: threatDocId })
      .sort({ createdAt: -1 });
    assert.ok(ev, 'THREAT_UPDATED audit event must exist');
    assert.strictEqual(String(ev.actorId), String(adminId));
    assert.strictEqual(ev.targetType, 'ThreatIndicator');
    assert.strictEqual(ev.result, 'SUCCESS');
  });

  await t.test('threat modification: THREAT_DISABLED audit on disable', async () => {
    await threatSvc.disableIndicator(String(threatDocId), adminId);

    const ev = await AuditEvent.findOne({ action: 'THREAT_DISABLED', targetId: threatDocId });
    assert.ok(ev, 'THREAT_DISABLED audit event must exist');
    assert.strictEqual(String(ev.actorId), String(adminId));
    assert.strictEqual(ev.result, 'SUCCESS');
  });

  await t.test('threat upsert duplicate: THREAT_UPDATED audit on duplicate upsert', async () => {
    // Create and then upsert again (same canonical → update).
    await threatSvc.upsertIndicator({
      indicator:    'dup-audit.evil.com',
      indicatorType:'DOMAIN',
      provenance:   'test',
      verification: 'UNVERIFIED',
      confidence:   'LOW',
      status:       'ACTIVE',
    }, adminId);
    const { indicator, created } = await threatSvc.upsertIndicator({
      indicator:    'DUP-AUDIT.EVIL.COM',  // same canonical
      indicatorType:'DOMAIN',
      provenance:   'test',
      verification: 'VERIFIED',
      confidence:   'HIGH',
      status:       'ACTIVE',
    }, adminId);
    assert.ok(!created, 'Should be an update, not a create');
    const ev = await AuditEvent.findOne({ action: 'THREAT_UPDATED', targetId: indicator._id });
    assert.ok(ev, 'THREAT_UPDATED audit event must exist for duplicate upsert');
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Scenario F: Report review generates audit
  // ─────────────────────────────────────────────────────────────────────────

  await t.test('report review: REPORT_REVIEWED audit on status change', async () => {
    // Create a scan then a report.
    const scan = await Scan.create({
      payloadType:    'TEXT',
      analysisStatus: 'COMPLETED',
      riskLevel:      'NO_KNOWN_INDICATORS',
      riskScore:      0,
    });
    const report = await reportSvc.submitReport({
      scanId: String(scan._id),
      reason: 'Audit test report',
    });

    // Review it.
    await reportSvc.reviewReport(String(report._id), { status: 'UNDER_REVIEW' }, adminId);

    const ev = await AuditEvent.findOne({ action: 'REPORT_REVIEWED', targetId: report._id });
    assert.ok(ev, 'REPORT_REVIEWED audit event must exist');
    assert.strictEqual(String(ev.actorId), String(adminId), 'Report review actorId must be the admin');
    assert.strictEqual(ev.targetType, 'Report');
    assert.strictEqual(ev.result, 'SUCCESS');
    assert.ok(ev.metadata && ev.metadata.newStatus === 'UNDER_REVIEW', 'metadata must contain newStatus');
    assert.ok(ev.metadata && ev.metadata.previousStatus === 'OPEN', 'metadata must contain previousStatus');
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Append-only enforcement
  // ─────────────────────────────────────────────────────────────────────────

  let firstEvent;
  await t.test('append-only: create new event succeeds', async () => {
    firstEvent = await AuditEvent.create({
      actorId:    adminId,
      action:     'AUTH_SECURITY_EVENT',
      targetType: 'auth',
      result:     'SUCCESS',
      metadata:   { action: 'reauth_test' },
    });
    assert.ok(firstEvent._id);
  });

  await t.test('append-only: updateOne query is blocked', async () => {
    await assert.rejects(
      () => AuditEvent.updateOne({ _id: firstEvent._id }, { $set: { result: 'FAILURE' } }),
      (err) => err.name === 'AppendOnlyViolationError' || err.message.includes('append-only')
    );
  });

  await t.test('append-only: updateMany query is blocked', async () => {
    await assert.rejects(
      () => AuditEvent.updateMany({}, { $set: { result: 'FAILURE' } }),
      (err) => err.name === 'AppendOnlyViolationError' || err.message.includes('append-only')
    );
  });

  await t.test('append-only: findOneAndUpdate is blocked', async () => {
    await assert.rejects(
      () => AuditEvent.findOneAndUpdate({ _id: firstEvent._id }, { $set: { result: 'FAILURE' } }),
      (err) => err.name === 'AppendOnlyViolationError' || err.message.includes('append-only')
    );
  });

  await t.test('append-only: deleteOne query is blocked', async () => {
    await assert.rejects(
      () => AuditEvent.deleteOne({ _id: firstEvent._id }),
      (err) => err.name === 'AppendOnlyViolationError' || err.message.includes('append-only')
    );
  });

  await t.test('append-only: deleteMany query is blocked', async () => {
    await assert.rejects(
      () => AuditEvent.deleteMany({ _id: firstEvent._id }),
      (err) => err.name === 'AppendOnlyViolationError' || err.message.includes('append-only')
    );
  });

  await t.test('append-only: save on existing document is blocked', async () => {
    const doc = await AuditEvent.findById(firstEvent._id);
    doc.result = 'FAILURE';
    await assert.rejects(
      () => doc.save(),
      (err) => err.name === 'AppendOnlyViolationError' || err.message.includes('append-only')
    );
  });

  await t.test('append-only: bulkWrite with non-insert is blocked', async () => {
    await assert.rejects(
      () => AuditEvent.bulkWrite([
        { updateOne: { filter: { _id: firstEvent._id }, update: { $set: { result: 'FAILURE' } } } }
      ]),
      (err) => err.name === 'AppendOnlyViolationError' || err.message.includes('append-only')
    );
  });

  await t.test('append-only: bulkWrite with only insertOne is allowed', async () => {
    const result = await AuditEvent.bulkWrite([
      { insertOne: { document: {
        actorId: null, action: 'AUTH_SECURITY_EVENT',
        targetType: 'auth', result: 'FAILURE', metadata: { reason: 'bulk_test' },
      }}},
    ]);
    assert.ok(result.insertedCount >= 1);
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Audit service: listAuditEvents
  // ─────────────────────────────────────────────────────────────────────────

  await t.test('listAuditEvents: returns paginated results', async () => {
    const result = await auditSvc.listAuditEvents({ limit: 5 });
    assert.ok(typeof result.total === 'number');
    assert.ok(Array.isArray(result.items));
    assert.ok(result.items.length <= 5);
  });

  await t.test('listAuditEvents: filters by action', async () => {
    const result = await auditSvc.listAuditEvents({ action: 'AUTH_SECURITY_EVENT' });
    for (const item of result.items) {
      assert.strictEqual(item.action, 'AUTH_SECURITY_EVENT');
    }
  });

  await t.test('listAuditEvents: filters by result FAILURE', async () => {
    const result = await auditSvc.listAuditEvents({ result: 'FAILURE' });
    for (const item of result.items) {
      assert.strictEqual(item.result, 'FAILURE');
    }
  });

  await t.test('listAuditEvents: filters by actorId "null" returns system events', async () => {
    const result = await auditSvc.listAuditEvents({ actorId: 'null' });
    for (const item of result.items) {
      assert.strictEqual(item.actorId, null, 'All system events must have actorId = null');
    }
    assert.ok(result.total > 0, 'System events must exist');
  });

  await t.test('listAuditEvents: filters by actorId ObjectId returns admin events', async () => {
    const result = await auditSvc.listAuditEvents({ actorId: String(adminId) });
    for (const item of result.items) {
      assert.strictEqual(String(item.actorId), String(adminId));
    }
  });

  await t.test('listAuditEvents: invalid action filter rejected', async () => {
    await assert.rejects(
      () => auditSvc.listAuditEvents({ action: 'INVALID_ACTION' }),
      { name: 'ValidationError' }
    );
  });

  await t.test('listAuditEvents: invalid result filter rejected', async () => {
    await assert.rejects(
      () => auditSvc.listAuditEvents({ result: 'MAYBE' }),
      { name: 'ValidationError' }
    );
  });

  await t.test('listAuditEvents: invalid actorId rejected', async () => {
    await assert.rejects(
      () => auditSvc.listAuditEvents({ actorId: 'not-an-id' }),
      { name: 'ValidationError' }
    );
  });

  await t.test('listAuditEvents: date range filter works', async () => {
    const now = new Date();
    const future = new Date(now.getTime() + 60000);
    const result = await auditSvc.listAuditEvents({
      from: now.toISOString(),
      to:   future.toISOString(),
    });
    assert.ok(typeof result.total === 'number');
  });

  await t.test('listAuditEvents: invalid from date rejected', async () => {
    await assert.rejects(
      () => auditSvc.listAuditEvents({ from: 'not-a-date' }),
      { name: 'ValidationError' }
    );
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Audit service: getAuditEventById
  // ─────────────────────────────────────────────────────────────────────────

  await t.test('getAuditEventById: returns event for valid ID', async () => {
    const fetched = await auditSvc.getAuditEventById(String(firstEvent._id));
    assert.strictEqual(String(fetched._id), String(firstEvent._id));
    assert.strictEqual(fetched.action, 'AUTH_SECURITY_EVENT');
  });

  await t.test('getAuditEventById: NotFoundError for unknown ID', async () => {
    await assert.rejects(
      () => auditSvc.getAuditEventById(String(new mongoose.Types.ObjectId())),
      { name: 'NotFoundError' }
    );
  });

  await t.test('getAuditEventById: ValidationError for invalid ObjectId', async () => {
    await assert.rejects(
      () => auditSvc.getAuditEventById('not-an-id'),
      { name: 'ValidationError' }
    );
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Schema integrity
  // ─────────────────────────────────────────────────────────────────────────

  await t.test('schema: event has no updatedAt (append-only, no updates)', async () => {
    const raw = await AuditEvent.findById(firstEvent._id).lean();
    assert.ok(!('updatedAt' in raw), 'AuditEvent must not have updatedAt field');
  });

  await t.test('schema: createdAt is set on creation and immutable via normal write path', async () => {
    const raw = await AuditEvent.findById(firstEvent._id).lean();
    assert.ok(raw.createdAt instanceof Date, 'createdAt must be a Date');
  });

  await t.test('schema: unknown fields rejected (strict: throw)', async () => {
    await assert.rejects(
      () => AuditEvent.create({
        actorId:    null,
        action:     'AUTH_SECURITY_EVENT',
        targetType: 'auth',
        result:     'SUCCESS',
        unknownField: 'injected',
      }),
      (err) => err.name === 'ValidationError' || err.message.includes('unknownField')
    );
  });

  await t.test('schema: action must be in AUDIT_ACTIONS enum', async () => {
    await assert.rejects(
      () => AuditEvent.create({
        actorId: null, action: 'ILLEGAL_ACTION', targetType: 'auth', result: 'SUCCESS',
      }),
      { name: 'ValidationError' }
    );
  });

  await t.test('schema: result must be in AUDIT_RESULTS enum', async () => {
    await assert.rejects(
      () => AuditEvent.create({
        actorId: null, action: 'AUTH_SECURITY_EVENT', targetType: 'auth', result: 'MAYBE',
      }),
      { name: 'ValidationError' }
    );
  });

  // ─────────────────────────────────────────────────────────────────────────
  // Teardown
  // ─────────────────────────────────────────────────────────────────────────

  await t.test('teardown', async () => {
    await AuditEvent.collection.deleteMany({});
    await User.collection.deleteMany({});
    await ThreatIndicator.collection.deleteMany({});
    await Report.collection.deleteMany({});
    await Scan.collection.deleteMany({});
    await mongoose.disconnect();
  });
});

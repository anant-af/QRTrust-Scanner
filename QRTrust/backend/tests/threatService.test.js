'use strict';

/**
 * Task 6 — Threat Service integration tests.
 *
 * Tests that require MongoDB (upsert, update, disable, lookup, audit).
 * Skipped gracefully when MongoDB is unavailable.
 *
 * Covers:
 *  - upsertIndicator: create (THREAT_CREATED audit)
 *  - upsertIndicator: update duplicate (THREAT_UPDATED audit)
 *  - Canonicalize-then-upsert: raw uppercase creates same doc as canonical
 *  - updateIndicator: mutable fields patched; identity fields rejected
 *  - disableIndicator: sets INACTIVE, THREAT_DISABLED audit
 *  - disableIndicator: idempotent
 *  - listIndicators: filter by type and status
 *  - getIndicatorById: found and not-found
 *  - lookupIndicator: finds active, skips inactive
 *  - lookupConfirmedThreatIndicators: gate logic
 *  - Confirmed-threat gate: VERIFIED + HIGH + ACTIVE only
 */

const test   = require('node:test');
const assert = require('node:assert/strict');

process.env.MONGODB_URI   = process.env.MONGODB_URI   || 'mongodb://127.0.0.1:27017/qrtrust_test';
require('./helpers/mongo').assertSafeTestDb();
process.env.JWT_SECRET    = process.env.JWT_SECRET    || 'a'.repeat(48);
process.env.BCRYPT_ROUNDS = process.env.BCRYPT_ROUNDS || '10';
process.env.NODE_ENV      = 'test';

const mongoose = require('mongoose');

// ── helpers ───────────────────────────────────────────────────────────────────
const ACTOR_ID = new mongoose.Types.ObjectId();

const VALID_DOMAIN = {
  indicator:     'evil.example.com',
  indicatorType: 'DOMAIN',
  provenance:    'manual-test',
  verification:  'UNVERIFIED',
  confidence:    'LOW',
  status:        'ACTIVE',
};

const CONFIRMED_DOMAIN_DATA = {
  indicator:     'confirmed.evil.com',
  indicatorType: 'DOMAIN',
  provenance:    'manual-test',
  verification:  'VERIFIED',
  confidence:    'HIGH',
  status:        'ACTIVE',
};

// ── probe MongoDB ─────────────────────────────────────────────────────────────
let mongoAvailable = false;
let ThreatIndicator;
let AuditEvent;
let svc;

async function probeAndSetup() {
  try {
    mongoose.set('sanitizeFilter', true);
    mongoose.set('strictQuery', true);
    await mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 3000 });
    const { initDatabase } = require('../models/initDatabase');
    try { await initDatabase(mongoose.connection); } catch (_) {}
    ThreatIndicator = require('../models/ThreatIndicator');
    AuditEvent      = require('../models/AuditEvent');
    svc             = require('../services/threatService');
    mongoAvailable  = true;
  } catch (_) {
    mongoAvailable = false;
  }
}

// ── integration suite ─────────────────────────────────────────────────────────
test('INTEGRATION — threat service with real MongoDB', async (t) => {
  await probeAndSetup();

  if (!mongoAvailable) {
    require('./helpers/mongo').skipOrFail(t, 'MongoDB not available — skipping threat service integration tests');
    return;
  }

  // ── setup ─────────────────────────────────────────────────────────────────────
  await t.test('setup — clean test collections', async () => {
    await ThreatIndicator.collection.deleteMany({});
    await AuditEvent.collection.deleteMany({});
  });

  // ── upsert: create ────────────────────────────────────────────────────────────
  let createdId;
  await t.test('upsertIndicator: creates new indicator with THREAT_CREATED audit', async () => {
    const { indicator, created } = await svc.upsertIndicator(VALID_DOMAIN, ACTOR_ID);
    assert.ok(created, 'Should return created=true for new indicator');
    assert.strictEqual(indicator.indicator, 'evil.example.com');
    assert.strictEqual(indicator.indicatorType, 'DOMAIN');
    createdId = indicator._id;

    const audit = await AuditEvent.findOne({ action: 'THREAT_CREATED', targetId: createdId });
    assert.ok(audit, 'THREAT_CREATED audit event must exist');
    assert.strictEqual(String(audit.actorId), String(ACTOR_ID));
    assert.strictEqual(audit.result, 'SUCCESS');
  });

  // ── upsert: update duplicate ──────────────────────────────────────────────────
  await t.test('upsertIndicator: updates existing on duplicate (same canonical + type)', async () => {
    const update = {
      ...VALID_DOMAIN,
      indicator:    'EVIL.EXAMPLE.COM',  // uppercase → same canonical
      verification: 'VERIFIED',
      confidence:   'HIGH',
    };
    const { indicator, created } = await svc.upsertIndicator(update, ACTOR_ID);
    assert.ok(!created, 'Should return created=false for duplicate');
    assert.strictEqual(String(indicator._id), String(createdId), 'Must update same doc');
    assert.strictEqual(indicator.verification, 'VERIFIED');
    assert.strictEqual(indicator.confidence,   'HIGH');

    const auditCount = await AuditEvent.countDocuments({ action: 'THREAT_UPDATED', targetId: createdId });
    assert.ok(auditCount >= 1, 'THREAT_UPDATED audit event must exist');
  });

  // ── upsert: canonicalization on create ────────────────────────────────────────
  await t.test('upsertIndicator: canonicalizes URL before write (strips query/fragment)', async () => {
    const raw = {
      indicator:     'HTTPS://Phish.Example.COM/path?token=123#frag',
      indicatorType: 'URL',
      provenance:    'test',
      verification:  'UNVERIFIED',
      confidence:    'LOW',
      status:        'ACTIVE',
    };
    const { indicator, created } = await svc.upsertIndicator(raw, ACTOR_ID);
    assert.ok(created);
    assert.strictEqual(indicator.indicator, 'https://phish.example.com/path');
    assert.ok(!indicator.indicator.includes('token'), 'Query must be stripped');
    assert.ok(!indicator.indicator.includes('#'),     'Fragment must be stripped');
  });

  // ── upsert: validation errors ──────────────────────────────────────────────────
  await t.test('upsertIndicator: rejects unknown indicatorType', async () => {
    await assert.rejects(
      () => svc.upsertIndicator({ ...VALID_DOMAIN, indicatorType: 'BADTYPE' }, ACTOR_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('upsertIndicator: rejects missing required field', async () => {
    const { provenance: _p, ...noProvenance } = VALID_DOMAIN;
    await assert.rejects(
      () => svc.upsertIndicator({ ...noProvenance, indicator: 'other.com' }, ACTOR_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('upsertIndicator: rejects indicator that cannot be canonicalized', async () => {
    await assert.rejects(
      () => svc.upsertIndicator(
        { ...VALID_DOMAIN, indicator: 'http://not.a.domain/path', indicatorType: 'DOMAIN' },
        ACTOR_ID
      ),
      { name: 'ValidationError' }
    );
  });

  // ── updateIndicator: mutable fields ─────────────────────────────────────────
  await t.test('updateIndicator: patches mutable fields', async () => {
    const doc = await svc.updateIndicator(String(createdId), { confidence: 'MEDIUM', status: 'INACTIVE' }, ACTOR_ID);
    assert.strictEqual(doc.confidence, 'MEDIUM');
    assert.strictEqual(doc.status, 'INACTIVE');
  });

  await t.test('updateIndicator: rejects attempt to change indicator value', async () => {
    await assert.rejects(
      () => svc.updateIndicator(String(createdId), { indicator: 'different.com' }, ACTOR_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('updateIndicator: rejects attempt to change indicatorType', async () => {
    await assert.rejects(
      () => svc.updateIndicator(String(createdId), { indicatorType: 'URL' }, ACTOR_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('updateIndicator: rejects unknown field', async () => {
    await assert.rejects(
      () => svc.updateIndicator(String(createdId), { unknownField: 'x' }, ACTOR_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('updateIndicator: rejects invalid enum value', async () => {
    await assert.rejects(
      () => svc.updateIndicator(String(createdId), { confidence: 'ULTRA' }, ACTOR_ID),
      { name: 'ValidationError' }
    );
  });

  await t.test('updateIndicator: throws NotFoundError for nonexistent ID', async () => {
    await assert.rejects(
      () => svc.updateIndicator(String(new mongoose.Types.ObjectId()), { confidence: 'MEDIUM' }, ACTOR_ID),
      { name: 'NotFoundError' }
    );
  });

  // ── disableIndicator ──────────────────────────────────────────────────────────
  await t.test('disableIndicator: sets status INACTIVE + THREAT_DISABLED audit', async () => {
    const { indicator: fresh } = await svc.upsertIndicator({
      indicator: 'to-disable.evil.com', indicatorType: 'DOMAIN',
      provenance: 'test', verification: 'UNVERIFIED', confidence: 'LOW', status: 'ACTIVE',
    }, ACTOR_ID);

    await svc.disableIndicator(String(fresh._id), ACTOR_ID);

    const reloaded = await ThreatIndicator.findById(fresh._id);
    assert.strictEqual(reloaded.status, 'INACTIVE');

    const audit = await AuditEvent.findOne({ action: 'THREAT_DISABLED', targetId: fresh._id });
    assert.ok(audit, 'THREAT_DISABLED audit event must exist');
    assert.strictEqual(String(audit.actorId), String(ACTOR_ID));
  });

  await t.test('disableIndicator: idempotent — already INACTIVE does not add audit event', async () => {
    const { indicator: alreadyOff } = await svc.upsertIndicator({
      indicator: 'already-off.evil.com', indicatorType: 'DOMAIN',
      provenance: 'test', verification: 'UNVERIFIED', confidence: 'LOW', status: 'INACTIVE',
    }, ACTOR_ID);
    const before = await AuditEvent.countDocuments({ action: 'THREAT_DISABLED', targetId: alreadyOff._id });
    await svc.disableIndicator(String(alreadyOff._id), ACTOR_ID);
    const after = await AuditEvent.countDocuments({ action: 'THREAT_DISABLED', targetId: alreadyOff._id });
    assert.strictEqual(before, after, 'No extra audit event for idempotent disable');
  });

  // ── listIndicators ─────────────────────────────────────────────────────────────
  await t.test('listIndicators: returns paginated results', async () => {
    const result = await svc.listIndicators({ limit: 5 });
    assert.ok(typeof result.total === 'number');
    assert.ok(Array.isArray(result.items));
    assert.ok(result.items.length <= 5);
    assert.ok(typeof result.page === 'number');
  });

  await t.test('listIndicators: filters by indicatorType', async () => {
    const result = await svc.listIndicators({ indicatorType: 'DOMAIN' });
    for (const item of result.items) {
      assert.strictEqual(item.indicatorType, 'DOMAIN');
    }
  });

  await t.test('listIndicators: filters by status ACTIVE', async () => {
    const result = await svc.listIndicators({ status: 'ACTIVE' });
    for (const item of result.items) {
      assert.strictEqual(item.status, 'ACTIVE');
    }
  });

  // ── getIndicatorById ───────────────────────────────────────────────────────────
  await t.test('getIndicatorById: returns indicator for valid ID', async () => {
    const { indicator: doc } = await svc.upsertIndicator({
      indicator: 'getbyid.evil.com', indicatorType: 'DOMAIN',
      provenance: 'test', verification: 'UNVERIFIED', confidence: 'LOW', status: 'ACTIVE',
    }, ACTOR_ID);
    const fetched = await svc.getIndicatorById(String(doc._id));
    assert.strictEqual(String(fetched._id), String(doc._id));
    assert.strictEqual(fetched.indicator, 'getbyid.evil.com');
  });

  await t.test('getIndicatorById: throws NotFoundError for missing ID', async () => {
    await assert.rejects(
      () => svc.getIndicatorById(String(new mongoose.Types.ObjectId())),
      { name: 'NotFoundError' }
    );
  });

  await t.test('getIndicatorById: throws ValidationError for invalid ObjectId format', async () => {
    await assert.rejects(
      () => svc.getIndicatorById('not-an-id'),
      { name: 'ValidationError' }
    );
  });

  // ── lookupIndicator ────────────────────────────────────────────────────────────
  await t.test('lookupIndicator: finds ACTIVE indicator (canonicalizes raw input)', async () => {
    await svc.upsertIndicator({
      indicator: 'lookup.evil.com', indicatorType: 'DOMAIN',
      provenance: 'test', verification: 'UNVERIFIED', confidence: 'LOW', status: 'ACTIVE',
    }, ACTOR_ID);

    const result = await svc.lookupIndicator('DOMAIN', 'LOOKUP.EVIL.COM'); // uppercase
    assert.ok(result.found);
    assert.ok(result.indicators.length > 0);
    assert.ok(result.canonicalResult.ok);
    assert.strictEqual(result.canonicalResult.canonical, 'lookup.evil.com');
  });

  await t.test('lookupIndicator: does not return INACTIVE indicators', async () => {
    await svc.upsertIndicator({
      indicator: 'inactive-lookup.evil.com', indicatorType: 'DOMAIN',
      provenance: 'test', verification: 'UNVERIFIED', confidence: 'LOW', status: 'INACTIVE',
    }, ACTOR_ID);

    const result = await svc.lookupIndicator('DOMAIN', 'inactive-lookup.evil.com');
    assert.ok(!result.found, 'INACTIVE indicator must not appear in lookup');
  });

  await t.test('lookupIndicator: returns { found: false } for unknown indicator', async () => {
    const result = await svc.lookupIndicator('DOMAIN', 'totally-unknown-xyz.example.com');
    assert.ok(!result.found);
    assert.strictEqual(result.indicators.length, 0);
  });

  await t.test('lookupIndicator: returns canonicalization error for bad input', async () => {
    const result = await svc.lookupIndicator('DOMAIN', 'http://has-scheme.com');
    assert.ok(!result.found);
    assert.ok(!result.canonicalResult.ok, 'Must report canonicalization failure');
  });

  // ── lookupConfirmedThreatIndicators ────────────────────────────────────────────
  await t.test('lookupConfirmedThreatIndicators: finds VERIFIED+HIGH+ACTIVE indicator', async () => {
    await svc.upsertIndicator(CONFIRMED_DOMAIN_DATA, ACTOR_ID);
    const result = await svc.lookupConfirmedThreatIndicators('DOMAIN', 'confirmed.evil.com');
    assert.ok(result.found);
    for (const ind of result.indicators) {
      assert.strictEqual(ind.verification, 'VERIFIED');
      assert.strictEqual(ind.confidence,   'HIGH');
      assert.strictEqual(ind.status,       'ACTIVE');
    }
  });

  await t.test('lookupConfirmedThreatIndicators: does NOT match UNVERIFIED+LOW+ACTIVE', async () => {
    await svc.upsertIndicator({
      indicator: 'unverified.evil.com', indicatorType: 'DOMAIN',
      provenance: 'test', verification: 'UNVERIFIED', confidence: 'LOW', status: 'ACTIVE',
    }, ACTOR_ID);
    const result = await svc.lookupConfirmedThreatIndicators('DOMAIN', 'unverified.evil.com');
    assert.ok(!result.found, 'UNVERIFIED indicator must not qualify for CONFIRMED_THREAT');
  });

  await t.test('lookupConfirmedThreatIndicators: does NOT match VERIFIED+HIGH+INACTIVE', async () => {
    await svc.upsertIndicator({
      indicator: 'inactive-confirmed.evil.com', indicatorType: 'DOMAIN',
      provenance: 'test', verification: 'VERIFIED', confidence: 'HIGH', status: 'INACTIVE',
    }, ACTOR_ID);
    const result = await svc.lookupConfirmedThreatIndicators('DOMAIN', 'inactive-confirmed.evil.com');
    assert.ok(!result.found, 'INACTIVE indicator must not qualify even if VERIFIED+HIGH');
  });

  // ── teardown ───────────────────────────────────────────────────────────────────
  await t.test('teardown', async () => {
    await ThreatIndicator.collection.deleteMany({});
    await AuditEvent.collection.deleteMany({});
    await mongoose.disconnect();
  });
});

'use strict';

/**
 * Mongoose-level model tests. They need `npm install` (mongoose). When
 * mongoose is not installed they are SKIPPED (never reported as passed).
 * No running MongoDB is required: only validation, schema metadata and
 * middleware are exercised.
 */

const test = require('node:test');
const assert = require('node:assert');

let mongoose = null;
try {
  mongoose = require('mongoose');
} catch (_) {
  /* skipped below */
}
const opts = { skip: mongoose ? false : 'mongoose is not installed (run npm install)' };

let M = {};
let mongoSchemas = null;
const NOW = new Date();
const HASH = '$2b$12$' + 'a'.repeat(53);
const oid = () => new (mongoose || { Types: { ObjectId: class {} } }).Types.ObjectId();

if (mongoose) {
  mongoose.set('bufferCommands', false); // fail fast instead of hanging if a hook were bypassed
  M = require('../../../_unmapped_reference/models_index');
  mongoSchemas = require('../../../_unmapped_reference/mongoSchemas');
}

async function isInvalid(build) {
  try {
    await build().validate();
    return false;
  } catch (_) {
    return true; // StrictModeError at construction OR ValidationError
  }
}
const mustBeInvalid = async (build, why) => assert.ok(await isInvalid(build), `should reject: ${why}`);
const mustBeValid = async (build) => build().validate();

const mkUser = (o = {}) => new M.User({ passwordHash: HASH, ...o });
const mkScan = (o = {}) =>
  new M.Scan({
    payloadType: 'URL', analysisStatus: 'COMPLETED', riskLevel: 'NO_KNOWN_INDICATORS', riskScore: 5,
    minimizedTarget: 'https://example.com/a', ...o,
  });
const mkEvidence = (o = {}) => ({ type: 'URL_SECURITY', source: 'URL_INSPECTOR', finding: 'f', severity: 'LOW', ...o });
const mkIndicator = (o = {}) =>
  new M.ThreatIndicator({
    indicator: 'evil.example', indicatorType: 'DOMAIN', provenance: 'manual-admin', verification: 'VERIFIED',
    confidence: 'HIGH', status: 'ACTIVE', createdBy: oid(), updatedBy: oid(), ...o,
  });
const mkReport = (o = {}) => new M.Report({ scanId: oid(), reason: 'phishing', status: 'OPEN', ...o });
const mkAudit = (o = {}) =>
  new M.AuditEvent({ action: 'THREAT_CREATED', targetType: 'THREAT_INDICATOR', targetId: oid(), result: 'SUCCESS', ...o });

// ---------- structure ----------

test('exactly five models bound to the approved collection names', opts, () => {
  assert.deepStrictEqual(Object.keys(M.models).sort(), ['auditEvents', 'reports', 'scans', 'threatIndicators', 'users']);
  for (const [name, Model] of Object.entries(M.models)) assert.strictEqual(Model.collection.name, name);
  assert.deepStrictEqual(mongoose.modelNames().sort(), ['AuditEvent', 'Report', 'Scan', 'ThreatIndicator', 'User']);
});

test('indexes match the final list exactly (no extras, no unique, no TTL)', opts, () => {
  const idx = (Model) => Model.schema.indexes().map(([fields, o]) => ({ fields, o }));
  assert.deepStrictEqual(idx(M.User), []);
  assert.deepStrictEqual(idx(M.Scan).map((i) => i.fields), [{ createdAt: -1 }]);
  assert.deepStrictEqual(idx(M.ThreatIndicator).map((i) => i.fields), [{ indicator: 1, indicatorType: 1 }]);
  assert.deepStrictEqual(idx(M.Report).map((i) => i.fields), [{ status: 1, createdAt: -1 }, { scanId: 1, createdAt: -1 }]);
  assert.deepStrictEqual(idx(M.AuditEvent).map((i) => i.fields), [{ actorId: 1, createdAt: -1 }, { createdAt: -1 }]);
  for (const Model of Object.values(M.models)) {
    for (const { o } of idx(Model)) {
      assert.ok(!o.unique, 'no unique indexes');
      assert.strictEqual(o.expireAfterSeconds, undefined, 'no TTL indexes');
    }
  }
});

test('Mongoose field set matches the $jsonSchema property set (no drift)', opts, () => {
  for (const [name, Model] of Object.entries(M.models)) {
    const mongooseFields = [...new Set(Object.keys(Model.schema.paths).map((p) => p.split('.')[0]))].sort();
    assert.deepStrictEqual(mongooseFields, Object.keys(mongoSchemas[name].properties).sort(), name);
  }
});

test('no field-level index/unique flags were smuggled in', opts, () => {
  for (const Model of Object.values(M.models)) {
    for (const [p, st] of Object.entries(Model.schema.paths)) {
      assert.ok(!st.options.index && !st.options.unique && !st.options.expires, `${Model.modelName}.${p}`);
    }
  }
});

// ---------- users ----------

test('users: valid admin, defaults, hash hidden', opts, async () => {
  const u = mkUser();
  await u.validate();
  assert.strictEqual(u.role, 'ADMIN');
  assert.strictEqual(u.isActive, true);
  assert.ok(u.createdAt instanceof Date && u.updatedAt instanceof Date);
  assert.strictEqual(u.toJSON().passwordHash, undefined);
  assert.strictEqual(u.toObject().passwordHash, undefined);
});

test('users: rejects plaintext, non-ADMIN role, missing hash, email/username/name', opts, async () => {
  await mustBeInvalid(() => mkUser({ passwordHash: 'hunter2' }), 'plaintext password');
  await mustBeInvalid(() => mkUser({ role: 'USER' }), 'non-ADMIN role');
  await mustBeInvalid(() => new M.User({}), 'missing passwordHash');
  await mustBeInvalid(() => mkUser({ email: 'a@b.co' }), 'email');
  await mustBeInvalid(() => mkUser({ username: 'x' }), 'username');
  await mustBeInvalid(() => mkUser({ name: 'x' }), 'name');
});

// ---------- scans ----------

test('scans: valid documents, defaults', opts, async () => {
  const s = mkScan();
  await s.validate();
  assert.deepStrictEqual([...s.indicatorsFound], []);
  assert.deepStrictEqual([...s.evidence], []);
  assert.strictEqual(s.llmExplanation, null);
  assert.ok(s.createdAt instanceof Date);
});

test('scans: riskScore null for INVALID/UNKNOWN/UNAVAILABLE, banded otherwise', opts, async () => {
  for (const level of ['INVALID', 'UNKNOWN', 'UNAVAILABLE']) {
    await mustBeValid(() => mkScan({ riskLevel: level, riskScore: null, payloadType: 'TEXT', minimizedTarget: null }));
    await mustBeInvalid(() => mkScan({ riskLevel: level, riskScore: 0 }), `${level} with 0`);
    await mustBeInvalid(() => mkScan({ riskLevel: level, riskScore: 42 }), `${level} with 42`);
  }
  await mustBeValid(() => mkScan({ riskLevel: 'NO_KNOWN_INDICATORS', riskScore: 19 }));
  await mustBeInvalid(() => mkScan({ riskLevel: 'NO_KNOWN_INDICATORS', riskScore: 20 }), '20 as NO_KNOWN');
  await mustBeValid(() => mkScan({ riskLevel: 'SUSPICIOUS', riskScore: 20 }));
  await mustBeValid(() => mkScan({ riskLevel: 'SUSPICIOUS', riskScore: 79 }));
  await mustBeInvalid(() => mkScan({ riskLevel: 'SUSPICIOUS', riskScore: 80 }), '80 as SUSPICIOUS');
  await mustBeInvalid(() => mkScan({ riskLevel: 'SUSPICIOUS', riskScore: null }), 'null score SUSPICIOUS');
  await mustBeInvalid(() => mkScan({ riskScore: 101 }), '>100');
  await mustBeInvalid(() => mkScan({ riskScore: -1 }), '<0');
  await mustBeInvalid(() => mkScan({ riskLevel: 'BOGUS' }), 'unknown level');
});

test('scans: CONFIRMED_THREAT needs an 80-100 score and at least one indicator', opts, async () => {
  await mustBeValid(() => mkScan({ riskLevel: 'CONFIRMED_THREAT', riskScore: 90, indicatorsFound: [oid()] }));
  await mustBeInvalid(() => mkScan({ riskLevel: 'CONFIRMED_THREAT', riskScore: 90 }), 'no indicators');
  await mustBeInvalid(() => mkScan({ riskLevel: 'CONFIRMED_THREAT', riskScore: 79, indicatorsFound: [oid()] }), 'score 79');
});

test('scans: URL target must be origin+pathname (no query/fragment/credentials)', opts, async () => {
  await mustBeInvalid(() => mkScan({ minimizedTarget: 'https://example.com/a?token=1' }), 'query');
  await mustBeInvalid(() => mkScan({ minimizedTarget: 'https://example.com/a#f' }), 'fragment');
  await mustBeInvalid(() => mkScan({ minimizedTarget: 'https://u:p@example.com/a' }), 'credentials');
  await mustBeInvalid(() => mkScan({ minimizedTarget: 'javascript:alert(1)' }), 'non-http');
  await mustBeValid(() => mkScan({ payloadType: 'TEXT', minimizedTarget: 'plain text', riskLevel: 'UNKNOWN', riskScore: null }));
  await mustBeInvalid(() => mkScan({ minimizedTarget: 'x'.repeat(8193), payloadType: 'TEXT', riskLevel: 'UNKNOWN', riskScore: null }), '>8192 chars');
});

test('scans: no userId / reporterId / raw payload / unknown fields', opts, async () => {
  await mustBeInvalid(() => mkScan({ userId: oid() }), 'userId');
  await mustBeInvalid(() => mkScan({ reporterId: oid() }), 'reporterId');
  await mustBeInvalid(() => mkScan({ rawPayload: 'x' }), 'rawPayload');
  await mustBeInvalid(() => mkScan({ payload: 'x' }), 'payload');
});

test('scans: array and string limits', opts, async () => {
  await mustBeValid(() => mkScan({ evidence: Array.from({ length: 20 }, () => mkEvidence()) }));
  await mustBeInvalid(() => mkScan({ evidence: Array.from({ length: 21 }, () => mkEvidence()) }), '21 evidence');
  await mustBeValid(() => mkScan({ indicatorsFound: Array.from({ length: 20 }, () => oid()) }));
  await mustBeInvalid(() => mkScan({ indicatorsFound: Array.from({ length: 21 }, () => oid()) }), '21 indicators');
  await mustBeInvalid(() => mkScan({ evidence: [mkEvidence({ finding: 'x'.repeat(501) })] }), 'finding 501');
  await mustBeValid(() => mkScan({ evidence: [mkEvidence({ finding: 'x'.repeat(500) })] }));
  await mustBeInvalid(() => mkScan({ evidence: [mkEvidence({ details: 'x'.repeat(2049) })] }), 'details 2049');
  await mustBeValid(() => mkScan({ evidence: [mkEvidence({ details: 'x'.repeat(2048) })] }));
  await mustBeInvalid(() => mkScan({ evidence: [mkEvidence({ type: 'BOGUS' })] }), 'evidence type');
  await mustBeInvalid(() => mkScan({ evidence: [mkEvidence({ source: 'EXTERNAL_API' })] }), 'evidence source');
  await mustBeInvalid(() => mkScan({ evidence: [mkEvidence({ severity: 'EXTREME' })] }), 'severity');
  await mustBeInvalid(() => mkScan({ evidence: [mkEvidence({ extra: 1 })] }), 'extra evidence field');
});

test('scans: llmExplanation size/shape limits', opts, async () => {
  const llm = (o = {}) => ({ explanation: 'e', keyFindings: ['a'], userAdvice: 'u', generatedAt: NOW, ...o });
  await mustBeValid(() => mkScan({ llmExplanation: llm() }));
  await mustBeValid(() => mkScan({ llmExplanation: null }));
  await mustBeValid(() => mkScan({ llmExplanation: llm({ explanation: 'x'.repeat(2000) }) }));
  await mustBeInvalid(() => mkScan({ llmExplanation: llm({ explanation: 'x'.repeat(2001) }) }), 'explanation 2001');
  await mustBeValid(() => mkScan({ llmExplanation: llm({ keyFindings: Array.from({ length: 10 }, () => 'k') }) }));
  await mustBeInvalid(() => mkScan({ llmExplanation: llm({ keyFindings: Array.from({ length: 11 }, () => 'k') }) }), '11 findings');
  await mustBeInvalid(() => mkScan({ llmExplanation: llm({ userAdvice: 'x'.repeat(1001) }) }), 'advice 1001');
  await mustBeInvalid(() => mkScan({ llmExplanation: llm({ extra: 'x' }) }), 'extra llm field');
  await mustBeInvalid(() => mkScan({ llmExplanation: { explanation: 'e' } }), 'incomplete llm object');
});

// ---------- threatIndicators ----------

test('threatIndicators: valid, required fields, enums, limits', opts, async () => {
  await mustBeValid(() => mkIndicator());
  await mustBeInvalid(() => mkIndicator({ createdBy: undefined }), 'missing createdBy');
  await mustBeInvalid(() => mkIndicator({ updatedBy: undefined }), 'missing updatedBy');
  await mustBeInvalid(() => mkIndicator({ provenance: undefined }), 'missing provenance');
  await mustBeInvalid(() => mkIndicator({ verification: 'MAYBE' }), 'verification');
  await mustBeInvalid(() => mkIndicator({ confidence: 'CERTAIN' }), 'confidence');
  await mustBeInvalid(() => mkIndicator({ status: 'DELETED' }), 'status');
  await mustBeInvalid(() => mkIndicator({ indicatorType: 'IP' }), 'indicatorType');
  await mustBeInvalid(() => mkIndicator({ indicator: 'x'.repeat(2049), indicatorType: 'PATTERN' }), 'indicator 2049');
  await mustBeValid(() => mkIndicator({ indicator: 'x'.repeat(2048), indicatorType: 'PATTERN' }));
  await mustBeInvalid(() => mkIndicator({ description: 'x'.repeat(1001) }), 'description 1001');
  await mustBeValid(() => mkIndicator({ description: 'x'.repeat(1000) }));
  await mustBeInvalid(() => mkIndicator({ externalSource: 'virustotal' }), 'external-intel field');
});

test('threatIndicators: canonical-form checks for DOMAIN and URL', opts, async () => {
  await mustBeInvalid(() => mkIndicator({ indicator: 'Evil.Example' }), 'uppercase domain');
  await mustBeInvalid(() => mkIndicator({ indicator: 'evil.example.' }), 'trailing dot');
  await mustBeInvalid(() => mkIndicator({ indicator: 'evil.example/path' }), 'domain with path');
  await mustBeValid(() => mkIndicator({ indicatorType: 'URL', indicator: 'https://evil.example/login' }));
  await mustBeInvalid(() => mkIndicator({ indicatorType: 'URL', indicator: 'https://evil.example/login?t=1' }), 'url query');
  await mustBeInvalid(() => mkIndicator({ indicatorType: 'URL', indicator: 'https://evil.example/#x' }), 'url fragment');
  await mustBeInvalid(() => mkIndicator({ indicatorType: 'URL', indicator: 'https://u:p@evil.example/' }), 'url credentials');
  await mustBeValid(() => mkIndicator({ indicatorType: 'UPI', indicator: 'scammer@upi' }));
  await mustBeValid(() => mkIndicator({ indicatorType: 'PATTERN', indicator: 'secure-login-*' }));
});

test('threatIndicators: CONFIRMED_THREAT gate is VERIFIED + HIGH + ACTIVE only', opts, () => {
  assert.ok(mkIndicator().qualifiesForConfirmedThreat());
  assert.ok(!mkIndicator({ verification: 'UNVERIFIED' }).qualifiesForConfirmedThreat());
  assert.ok(!mkIndicator({ confidence: 'MEDIUM' }).qualifiesForConfirmedThreat());
  assert.ok(!mkIndicator({ status: 'INACTIVE' }).qualifiesForConfirmedThreat());
  assert.ok(!mkIndicator({ status: 'EXPIRED' }).qualifiesForConfirmedThreat());
  assert.ok(M.ThreatIndicator.qualifiesForConfirmedThreat({ verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE' }));
  assert.deepStrictEqual({ ...M.ThreatIndicator.CONFIRMED_THREAT_FILTER }, { verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE' });
});

// ---------- reports ----------

test('reports: valid, limits, no reporter/IP/identifier fields', opts, async () => {
  await mustBeValid(() => mkReport());
  await mustBeValid(() => mkReport({ description: 'x'.repeat(2000) }));
  await mustBeInvalid(() => mkReport({ description: 'x'.repeat(2001) }), 'description 2001');
  await mustBeValid(() => mkReport({ reason: 'x'.repeat(200) }));
  await mustBeInvalid(() => mkReport({ reason: 'x'.repeat(201) }), 'reason 201');
  await mustBeInvalid(() => mkReport({ reason: '' }), 'empty reason');
  await mustBeInvalid(() => mkReport({ scanId: undefined }), 'missing scanId');
  await mustBeInvalid(() => mkReport({ status: 'CLOSED' }), 'bad status');
  await mustBeInvalid(() => mkReport({ status: undefined }), 'missing status');
  await mustBeInvalid(() => mkReport({ reporterId: oid() }), 'reporterId');
  await mustBeInvalid(() => mkReport({ userId: oid() }), 'userId');
  await mustBeInvalid(() => mkReport({ ipAddress: '1.2.3.4' }), 'ip address');
  await mustBeInvalid(() => mkReport({ fingerprint: 'abc' }), 'persistent anonymous id');
  const r = mkReport();
  assert.strictEqual(r.reviewedBy, null);
  assert.strictEqual(r.reviewedAt, null);
});

// ---------- auditEvents ----------

test('auditEvents: valid, system event has actorId null, enums, metadata', opts, async () => {
  const sys = mkAudit();
  await sys.validate();
  assert.strictEqual(sys.actorId, null);
  assert.strictEqual(sys.updatedAt, undefined);
  await mustBeValid(() => mkAudit({ actorId: oid(), metadata: { note: 'ok' } }));
  await mustBeValid(() => mkAudit({ action: 'AUTH_SECURITY_EVENT', result: 'FAILURE', targetId: null }));
  await mustBeInvalid(() => mkAudit({ action: 'SCAN_CREATED' }), 'unlisted action');
  await mustBeInvalid(() => mkAudit({ result: 'MAYBE' }), 'result');
  await mustBeInvalid(() => mkAudit({ targetType: undefined }), 'missing targetType');
  await mustBeInvalid(() => mkAudit({ metadata: { $where: '1' } }), '$ key in metadata');
  await mustBeInvalid(() => mkAudit({ metadata: { s: 'x'.repeat(4097) } }), 'metadata > 4 KB');
  await mustBeInvalid(() => mkAudit({ metadata: 'string' }), 'metadata not object');
  await mustBeInvalid(() => mkAudit({ updatedAt: NOW }), 'updatedAt');
});

test('auditEvents: append-only at the application level', opts, async () => {
  const E = M.AuditEvent;
  const blocked = { name: 'AppendOnlyViolationError' };
  await assert.rejects(E.updateOne({}, { $set: { result: 'FAILURE' } }).exec(), blocked);
  await assert.rejects(E.updateMany({}, { $set: { result: 'FAILURE' } }).exec(), blocked);
  await assert.rejects(E.replaceOne({}, { action: 'ADMIN_CREATED' }).exec(), blocked);
  await assert.rejects(E.findOneAndUpdate({}, { $set: { result: 'FAILURE' } }).exec(), blocked);
  await assert.rejects(E.findByIdAndUpdate(oid(), { $set: { result: 'FAILURE' } }).exec(), blocked);
  await assert.rejects(E.findOneAndReplace({}, { action: 'ADMIN_CREATED' }).exec(), blocked);
  await assert.rejects(E.deleteOne({}).exec(), blocked);
  await assert.rejects(E.deleteMany({}).exec(), blocked);
  await assert.rejects(E.findOneAndDelete({}).exec(), blocked);
  await assert.rejects(E.findByIdAndDelete(oid()).exec(), blocked);

  const persisted = mkAudit();
  persisted.isNew = false; // simulate a document loaded from the database
  await assert.rejects(persisted.save(), blocked);
  await assert.rejects(persisted.deleteOne(), blocked);

  await assert.rejects(E.bulkWrite([{ updateOne: { filter: {}, update: { $set: { result: 'FAILURE' } } } }]), blocked);
  await assert.rejects(E.bulkWrite([{ deleteMany: { filter: {} } }]), blocked);
  await assert.rejects(E.bulkWrite([{ insertOne: { document: {} } }, { deleteOne: { filter: {} } }]), blocked);
});

test('auditEvents: createdAt is immutable', opts, () => {
  assert.strictEqual(M.AuditEvent.schema.path('createdAt').options.immutable, true);
});

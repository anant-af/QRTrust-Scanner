'use strict';

const test = require('node:test');
const assert = require('node:assert');
const schemas = require('../../../_unmapped_reference/mongoSchemas');
const { validate, objectIdStub: oid } = require('./helpers/jsonSchemaEval');

const NOW = new Date();
const HASH = '$2b$12$' + 'a'.repeat(53);

const user = (o = {}) => ({ passwordHash: HASH, role: 'ADMIN', isActive: true, createdAt: NOW, updatedAt: NOW, ...o });
const scan = (o = {}) => ({
  payloadType: 'URL', analysisStatus: 'COMPLETED', riskScore: 10, riskLevel: 'NO_KNOWN_INDICATORS',
  minimizedTarget: 'https://example.com/a', indicatorsFound: [], evidence: [], llmExplanation: null,
  createdAt: NOW, updatedAt: NOW, ...o,
});
const evidence = (o = {}) => ({ type: 'URL_SECURITY', source: 'URL_INSPECTOR', finding: 'f', severity: 'LOW', ...o });
const indicator = (o = {}) => ({
  indicator: 'evil.example', indicatorType: 'DOMAIN', provenance: 'manual-admin', verification: 'VERIFIED',
  confidence: 'HIGH', status: 'ACTIVE', createdBy: oid(), updatedBy: oid(), createdAt: NOW, updatedAt: NOW, ...o,
});
const report = (o = {}) => ({ scanId: oid(), reason: 'phishing', status: 'OPEN', createdAt: NOW, updatedAt: NOW, ...o });
const audit = (o = {}) => ({ actorId: null, action: 'THREAT_CREATED', targetType: 'THREAT_INDICATOR', targetId: oid(), result: 'SUCCESS', createdAt: NOW, ...o });

const ok = (name, doc) => assert.ok(validate(schemas[name], doc), `${name} should accept`);
const bad = (name, doc, why) => assert.ok(!validate(schemas[name], doc), `${name} should reject: ${why}`);

test('exactly the five approved collections have validators', () => {
  assert.deepStrictEqual(Object.keys(schemas).sort(), ['auditEvents', 'reports', 'scans', 'threatIndicators', 'users']);
});

test('every schema is closed (additionalProperties:false)', () => {
  for (const [name, s] of Object.entries(schemas)) assert.strictEqual(s.additionalProperties, false, name);
});

test('forbidden fields are absent from every schema', () => {
  const forbidden = ['email', 'username', 'name', 'userId', 'reporterId', 'ip', 'ipAddress', 'payload', 'rawPayload', 'rawUrl', 'url'];
  for (const [name, s] of Object.entries(schemas)) {
    for (const f of forbidden) assert.ok(!(f in s.properties), `${name} must not have ${f}`);
  }
});

test('users', () => {
  ok('users', user());
  ok('users', user({ isActive: false }));
  bad('users', user({ role: 'USER' }), 'non-ADMIN role');
  bad('users', user({ passwordHash: 'plaintext' }), 'non-bcrypt');
  bad('users', user({ email: 'a@b.c' }), 'email');
  bad('users', user({ username: 'x' }), 'username');
  bad('users', { ...user(), isActive: 'yes' }, 'non-bool');
  const { passwordHash, ...noHash } = user();
  bad('users', noHash, 'missing passwordHash');
});

test('scans: riskScore/riskLevel rules', () => {
  for (const level of ['UNKNOWN', 'UNAVAILABLE', 'INVALID']) {
    ok('scans', scan({ riskLevel: level, riskScore: null, minimizedTarget: null, payloadType: 'TEXT' }));
    bad('scans', scan({ riskLevel: level, riskScore: 0 }), `${level} with score`);
    bad('scans', scan({ riskLevel: level, riskScore: 50 }), `${level} with score`);
  }
  ok('scans', scan({ riskLevel: 'NO_KNOWN_INDICATORS', riskScore: 0 }));
  ok('scans', scan({ riskLevel: 'NO_KNOWN_INDICATORS', riskScore: 19 }));
  bad('scans', scan({ riskLevel: 'NO_KNOWN_INDICATORS', riskScore: 20 }), 'out of band');
  bad('scans', scan({ riskLevel: 'NO_KNOWN_INDICATORS', riskScore: null }), 'scored level, null score');
  ok('scans', scan({ riskLevel: 'SUSPICIOUS', riskScore: 20 }));
  ok('scans', scan({ riskLevel: 'SUSPICIOUS', riskScore: 79 }));
  bad('scans', scan({ riskLevel: 'SUSPICIOUS', riskScore: 80 }), 'out of band');
  bad('scans', scan({ riskLevel: 'SUSPICIOUS', riskScore: 19 }), 'out of band');
  ok('scans', scan({ riskLevel: 'CONFIRMED_THREAT', riskScore: 80, indicatorsFound: [oid()] }));
  ok('scans', scan({ riskLevel: 'CONFIRMED_THREAT', riskScore: 100, indicatorsFound: [oid()] }));
  bad('scans', scan({ riskLevel: 'CONFIRMED_THREAT', riskScore: 79, indicatorsFound: [oid()] }), 'out of band');
  bad('scans', scan({ riskLevel: 'CONFIRMED_THREAT', riskScore: 101, indicatorsFound: [oid()] }), '>100');
  bad('scans', scan({ riskLevel: 'CONFIRMED_THREAT', riskScore: 90, indicatorsFound: [] }), 'no indicators');
  bad('scans', scan({ riskScore: -1 }), 'negative');
  bad('scans', scan({ riskLevel: 'BOGUS' }), 'unknown level');
});

test('scans: URL minimizedTarget has no query/fragment/credentials', () => {
  ok('scans', scan({ minimizedTarget: 'https://example.com/a' }));
  ok('scans', scan({ minimizedTarget: null }));
  bad('scans', scan({ minimizedTarget: 'https://example.com/a?token=1' }), 'query');
  bad('scans', scan({ minimizedTarget: 'https://example.com/a#x' }), 'fragment');
  bad('scans', scan({ minimizedTarget: 'https://user:pw@example.com/a' }), 'credentials');
  bad('scans', scan({ minimizedTarget: 'https://user@example.com/a' }), 'user-info');
  // non-URL payload types are not subject to the URL shape rule
  ok('scans', scan({ payloadType: 'TEXT', minimizedTarget: 'hello world', riskLevel: 'UNKNOWN', riskScore: null }));
});

test('scans: forbidden fields and size limits', () => {
  bad('scans', scan({ userId: oid() }), 'userId');
  bad('scans', scan({ reporterId: oid() }), 'reporterId');
  bad('scans', scan({ rawPayload: 'x' }), 'raw payload');
  bad('scans', scan({ payload: 'x' }), 'payload');
  ok('scans', scan({ evidence: Array.from({ length: 20 }, () => evidence()) }));
  bad('scans', scan({ evidence: Array.from({ length: 21 }, () => evidence()) }), '21 evidence');
  ok('scans', scan({ indicatorsFound: Array.from({ length: 20 }, () => oid()) }));
  bad('scans', scan({ indicatorsFound: Array.from({ length: 21 }, () => oid()) }), '21 indicators');
  bad('scans', scan({ evidence: [evidence({ finding: 'x'.repeat(501) })] }), 'finding 501');
  ok('scans', scan({ evidence: [evidence({ finding: 'x'.repeat(500) })] }));
  bad('scans', scan({ evidence: [evidence({ details: 'x'.repeat(2049) })] }), 'details 2049');
  ok('scans', scan({ evidence: [evidence({ details: 'x'.repeat(2048) })] }));
  bad('scans', scan({ evidence: [evidence({ type: 'BOGUS' })] }), 'bad type');
  bad('scans', scan({ evidence: [evidence({ source: 'EXTERNAL_API' })] }), 'bad source');
  bad('scans', scan({ evidence: [evidence({ severity: 'EXTREME' })] }), 'bad severity');
  bad('scans', scan({ evidence: [evidence({ extra: 1 })] }), 'extra evidence field');
  ok('scans', scan({ evidence: [evidence({ indicatorId: oid() })] }));
  ok('scans', scan({ evidence: [evidence({ indicatorId: null })] }));
});

test('scans: llmExplanation limits', () => {
  const llm = (o = {}) => ({ explanation: 'e', keyFindings: ['a'], userAdvice: 'u', generatedAt: NOW, ...o });
  ok('scans', scan({ llmExplanation: llm() }));
  ok('scans', scan({ llmExplanation: null }));
  ok('scans', scan({ llmExplanation: llm({ explanation: 'x'.repeat(2000) }) }));
  bad('scans', scan({ llmExplanation: llm({ explanation: 'x'.repeat(2001) }) }), 'explanation 2001');
  ok('scans', scan({ llmExplanation: llm({ keyFindings: Array.from({ length: 10 }, () => 'k') }) }));
  bad('scans', scan({ llmExplanation: llm({ keyFindings: Array.from({ length: 11 }, () => 'k') }) }), '11 findings');
  ok('scans', scan({ llmExplanation: llm({ userAdvice: 'x'.repeat(1000) }) }));
  bad('scans', scan({ llmExplanation: llm({ userAdvice: 'x'.repeat(1001) }) }), 'advice 1001');
  bad('scans', scan({ llmExplanation: llm({ extra: 'x' }) }), 'extra llm field');
  bad('scans', scan({ llmExplanation: { explanation: 'e' } }), 'incomplete llm object');
});

test('threatIndicators', () => {
  ok('threatIndicators', indicator());
  ok('threatIndicators', indicator({ expiresAt: NOW, reviewAt: NOW, firstSeenAt: NOW, lastSeenAt: NOW, description: 'd' }));
  for (const t of ['DOMAIN', 'URL', 'UPI', 'PATTERN']) ok('threatIndicators', indicator({ indicatorType: t }));
  bad('threatIndicators', indicator({ indicatorType: 'IP' }), 'bad type');
  bad('threatIndicators', indicator({ verification: 'MAYBE' }), 'bad verification');
  bad('threatIndicators', indicator({ confidence: 'CERTAIN' }), 'bad confidence');
  bad('threatIndicators', indicator({ status: 'DELETED' }), 'bad status');
  bad('threatIndicators', indicator({ indicator: 'x'.repeat(2049) }), 'indicator 2049');
  ok('threatIndicators', indicator({ indicator: 'x'.repeat(2048) }));
  bad('threatIndicators', indicator({ indicator: '' }), 'empty indicator');
  bad('threatIndicators', indicator({ description: 'x'.repeat(1001) }), 'description 1001');
  ok('threatIndicators', indicator({ description: 'x'.repeat(1000) }));
  bad('threatIndicators', indicator({ externalSource: 'virustotal' }), 'external field');
  const { createdBy, ...noCreator } = indicator();
  bad('threatIndicators', noCreator, 'missing createdBy');
  const { updatedBy, ...noUpdater } = indicator();
  bad('threatIndicators', noUpdater, 'missing updatedBy');
});

test('reports', () => {
  ok('reports', report());
  ok('reports', report({ description: 'd', reviewedBy: oid(), reviewedAt: NOW, status: 'RESOLVED' }));
  ok('reports', report({ reviewedBy: null, reviewedAt: null }));
  for (const s of ['OPEN', 'UNDER_REVIEW', 'RESOLVED', 'REJECTED']) ok('reports', report({ status: s }));
  bad('reports', report({ status: 'CLOSED' }), 'bad status');
  bad('reports', report({ reason: 'x'.repeat(201) }), 'reason 201');
  ok('reports', report({ reason: 'x'.repeat(200) }));
  bad('reports', report({ reason: '' }), 'empty reason');
  bad('reports', report({ description: 'x'.repeat(2001) }), 'description 2001');
  ok('reports', report({ description: 'x'.repeat(2000) }));
  bad('reports', report({ reporterId: oid() }), 'reporterId');
  bad('reports', report({ userId: oid() }), 'userId');
  bad('reports', report({ ipAddress: '1.2.3.4' }), 'IP address');
  bad('reports', report({ ip: '1.2.3.4' }), 'ip');
  bad('reports', report({ fingerprint: 'abc' }), 'persistent anonymous identifier');
  const { scanId, ...noScan } = report();
  bad('reports', noScan, 'missing scanId');
});

test('auditEvents', () => {
  ok('auditEvents', audit());
  ok('auditEvents', audit({ actorId: oid() }));
  ok('auditEvents', audit({ targetId: null, metadata: { a: 1 } }));
  for (const a of ['ADMIN_CREATED', 'THREAT_CREATED', 'THREAT_UPDATED', 'THREAT_DISABLED', 'REPORT_REVIEWED', 'AUTH_SECURITY_EVENT']) {
    ok('auditEvents', audit({ action: a }));
  }
  bad('auditEvents', audit({ action: 'SCAN_CREATED' }), 'unlisted action');
  bad('auditEvents', audit({ result: 'MAYBE' }), 'bad result');
  bad('auditEvents', audit({ metadata: 'string' }), 'metadata not object');
  bad('auditEvents', audit({ updatedAt: NOW }), 'no updatedAt on append-only events');
  const { targetType, ...noTarget } = audit();
  bad('auditEvents', noTarget, 'missing targetType');
});

'use strict';

/**
 * Scan API through the REAL Express app (no MongoDB needed):
 * POST /api/scan/analyze, GET /api/scan/:id, GET /api/admin/scans.
 * Model statics are stubbed where the DB would be hit; the controller, routes,
 * middleware, body limits, auth, error handler and response mapping are real.
 */

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.RATE_LIMIT_MAX = '100000';

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const mongoose = require('mongoose');

mongoose.set('bufferCommands', false);

const User = require('../models/User');
const Scan = require('../models/Scan');
const { issueToken } = require('../services/authService');
const scanController = require('../controllers/scanController');
const { ScanError } = require('../services/analysisService');

const ADMIN = { _id: new mongoose.Types.ObjectId(), role: 'ADMIN', isActive: true };
User.findOne = () => ({ lean: async () => ({ ...ADMIN }) });
const app = require('../app');

let server; let base; let token;
before(async () => {
  token = issueToken(ADMIN);
  await new Promise((r) => { server = http.createServer(app).listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(async () => { await new Promise((r) => server.close(r)); });

const SAMPLE_ID = '64b7f0c2a1b2c3d4e5f60718';
const fullScan = {
  scan: {
    id: SAMPLE_ID, payloadType: 'URL', analysisStatus: 'COMPLETED', riskScore: 0, riskLevel: 'NO_KNOWN_INDICATORS',
    minimizedTarget: 'https://example.com/a', indicatorsFound: [], evidence: [], llmExplanation: null, createdAt: new Date().toISOString(),
  },
  explanationStatus: 'DISABLED',
};
let analyzeArgs;
beforeEach(() => {
  analyzeArgs = [];
  scanController.setScanService({ analyze: async (...a) => { analyzeArgs.push(a); return fullScan; } });
});

const post = (body, headers = {}) => fetch(`${base}/api/scan/analyze`, {
  method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body),
});
const get = (path, auth = false) => fetch(base + path, { headers: auth ? { Authorization: `Bearer ${token}` } : {} });

// ── POST /api/scan/analyze ───────────────────────────────────────────────────

test('POST analyze: 201 with scan + explanationStatus', async () => {
  const res = await post({ payload: 'https://example.com' });
  assert.equal(res.status, 201);
  const j = await res.json();
  assert.equal(j.scan.riskLevel, 'NO_KNOWN_INDICATORS');
  assert.equal(j.explanationStatus, 'DISABLED');
  assert.deepEqual(analyzeArgs, [['https://example.com']]);
});

test('POST analyze: the ONLY client input used is the payload (risk fields are ignored)', async () => {
  const res = await post({ payload: 'hello', riskScore: 100, riskLevel: 'CONFIRMED_THREAT', hasConfirmedThreatIndicator: true, evidence: [{}], indicatorsFound: ['x'], __proto__: { admin: true }, constructor: { prototype: { x: 1 } } });
  assert.equal(res.status, 201);
  assert.deepEqual(analyzeArgs, [['hello']], 'service received exactly one argument: the payload string');
  assert.equal({}.admin, undefined, 'no prototype pollution');
});

test('POST analyze: qr_data alias works; both keys → 400; neither → 400', async () => {
  assert.equal((await post({ qr_data: 'x' })).status, 201);
  assert.equal((await post({ payload: 'x', qr_data: 'y' })).status, 400);
  scanController.setScanService({ analyze: async (p) => { throw new ScanError(400, 'PAYLOAD_REQUIRED', 'payload must be a non-empty string'); } });
  const res = await post({});
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'PAYLOAD_REQUIRED');
});

test('POST analyze: non-object bodies → 400; wrong content-type → 400; malformed JSON → 400', async () => {
  // Use the REAL classifier-backed validation, as the production service does.
  const { classifyPayload } = require('../services/payloadClassifier');
  scanController.setScanService({ analyze: async (p) => { const c = classifyPayload(p); if (!c.ok) throw new ScanError(400, c.code, c.message); return fullScan; } });
  assert.equal((await post('[]')).status, 400);
  assert.equal((await post('"str"')).status, 400);
  assert.equal((await post('null')).status, 400);
  const plain = await fetch(`${base}/api/scan/analyze`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'https://example.com' });
  assert.equal(plain.status, 400);
  const bad = await post('{"payload":');
  assert.equal(bad.status, 400);
  assert.equal((await bad.json()).error.code, 'BAD_JSON');
});

test('POST analyze: body > 8 KB → 413 before the service is called', async () => {
  const res = await post({ payload: 'a'.repeat(9000) });
  assert.equal(res.status, 413);
  assert.equal(analyzeArgs.length, 0);
});

test('POST analyze: service errors map to the right HTTP status and never leak internals', async () => {
  scanController.setScanService({ analyze: async () => { throw new ScanError(413, 'PAYLOAD_TOO_LARGE', 'payload exceeds the 8192-byte limit'); } });
  assert.equal((await post({ payload: 'x' })).status, 413);

  scanController.setScanService({ analyze: async () => { throw new ScanError(503, 'SERVICE_BUSY', 'busy'); } });
  const busy = await post({ payload: 'x' });
  assert.equal(busy.status, 503);
  assert.equal(busy.headers.get('retry-after'), '5');

  scanController.setScanService({ analyze: async () => { throw new Error('secret stack detail /etc/passwd'); } });
  const boom = await post({ payload: 'x' });
  assert.equal(boom.status, 500);
  const text = await boom.text();
  assert.ok(!text.includes('passwd') && !text.includes('stack'));
  assert.equal(JSON.parse(text).error.code, 'INTERNAL_ERROR');
});

// ── GET /api/scan/:id ────────────────────────────────────────────────────────

const stored = (over = {}) => ({
  _id: new mongoose.Types.ObjectId(SAMPLE_ID), payloadType: 'URL', analysisStatus: 'COMPLETED', riskScore: 79, riskLevel: 'SUSPICIOUS',
  minimizedTarget: 'https://example.com/private/path', indicatorsFound: [new mongoose.Types.ObjectId()],
  evidence: [{ type: 'URL_SECURITY', source: 'URL_INSPECTOR', indicatorId: null, finding: 'f', severity: 'HIGH', details: 'Host: example.com' }],
  llmExplanation: { explanation: 'e', keyFindings: ['k'], userAdvice: 'a', generatedAt: new Date() }, createdAt: new Date(), ...over,
});

test('GET /api/scan/:id: anonymous, reduced public view (no ids, no details, origin-only target)', async () => {
  let asked;
  const orig = Scan.findById;
  Scan.findById = (id) => { asked = id; return { lean: async () => stored() }; };
  try {
    const res = await get(`/api/scan/${SAMPLE_ID}`);
    assert.equal(res.status, 200);
    const { scan } = await res.json();
    assert.equal(asked, SAMPLE_ID);
    assert.equal(scan.riskLevel, 'SUSPICIOUS');
    assert.equal(scan.target, 'https://example.com');
    assert.equal(scan.indicatorsFound, undefined);
    assert.equal(scan.minimizedTarget, undefined);
    assert.equal(scan.evidence[0].details, undefined);
    assert.equal(scan.evidence[0].indicatorId, undefined);
    assert.equal(scan.llmExplanation.explanation, 'e');
    assert.ok(!JSON.stringify(scan).includes('/private/path'));
  } finally { Scan.findById = orig; }
});

test('GET /api/scan/:id: UPI target is masked; TEXT has none', async () => {
  const orig = Scan.findById;
  Scan.findById = () => ({ lean: async () => stored({ payloadType: 'UPI', minimizedTarget: 'merchant@okaxis' }) });
  try {
    const j = await (await get(`/api/scan/${SAMPLE_ID}`)).json();
    assert.equal(j.scan.target, 'me***@okaxis');
    Scan.findById = () => ({ lean: async () => stored({ payloadType: 'TEXT', minimizedTarget: null }) });
    assert.equal((await (await get(`/api/scan/${SAMPLE_ID}`)).json()).scan.target, null);
  } finally { Scan.findById = orig; }
});

test('GET /api/scan/:id: 404 for unknown, 400 for malformed ids and NoSQL-operator attempts', async () => {
  const orig = Scan.findById;
  let called = 0;
  Scan.findById = () => { called += 1; return { lean: async () => null }; };
  try {
    assert.equal((await get(`/api/scan/${SAMPLE_ID}`)).status, 404);
    assert.equal(called, 1);
    for (const bad of ['abc', '..%2F..%2Fetc%2Fpasswd', 'zzzzzzzzzzzzzzzzzzzzzzzz', '%7B%22%24ne%22%3Anull%7D', `${SAMPLE_ID}0`, '12345678901234567890123']) {
      const res = await get(`/api/scan/${bad}`);
      assert.equal(res.status, 400, bad);
      assert.equal((await res.json()).error.code, 'INVALID_ID');
    }
    assert.equal(called, 1, 'invalid ids never reach the database');
  } finally { Scan.findById = orig; }
});

// ── GET /api/admin/scans ─────────────────────────────────────────────────────

function stubScanList(items, total) {
  const calls = {};
  const origFind = Scan.find; const origCount = Scan.countDocuments;
  Scan.find = (filter) => {
    calls.filter = filter;
    const q = { sort: (s) => { calls.sort = s; return q; }, skip: (n) => { calls.skip = n; return q; }, limit: (n) => { calls.limit = n; return q; }, lean: async () => items };
    return q;
  };
  Scan.countDocuments = async (f) => { calls.countFilter = f; return total; };
  return { calls, restore: () => { Scan.find = origFind; Scan.countDocuments = origCount; } };
}

test('GET /api/admin/scans: anonymous → 401', async () => {
  assert.equal((await get('/api/admin/scans')).status, 401);
});

test('GET /api/admin/scans: ADMIN gets paginated FULL view; filters validated and applied', async () => {
  const s = stubScanList([stored()], 41);
  try {
    const res = await get('/api/admin/scans?page=2&limit=10&riskLevel=SUSPICIOUS&payloadType=URL&analysisStatus=COMPLETED', true);
    assert.equal(res.status, 200);
    const j = await res.json();
    assert.equal(j.total, 41); assert.equal(j.page, 2); assert.equal(j.limit, 10);
    assert.equal(j.items[0].minimizedTarget, 'https://example.com/private/path');
    assert.equal(j.items[0].evidence[0].details, 'Host: example.com');
    assert.equal(j.items[0].indicatorsFound.length, 1);
    assert.deepEqual(s.calls.filter, { riskLevel: 'SUSPICIOUS', payloadType: 'URL', analysisStatus: 'COMPLETED' });
    assert.equal(s.calls.skip, 10); assert.equal(s.calls.limit, 10);
    assert.deepEqual(s.calls.sort, { createdAt: -1 });
    const def = await get('/api/admin/scans', true);
    assert.equal((await def.json()).limit, 20);
  } finally { s.restore(); }
});

test('GET /api/admin/scans: invalid / injected query parameters → 400 (never reach the DB)', async () => {
  const s = stubScanList([], 0);
  try {
    for (const q of ['page=0', 'page=-1', 'page=abc', 'limit=101', 'limit=0', 'riskLevel=EVIL', 'riskLevel[$ne]=x', 'riskLevel[]=SUSPICIOUS&riskLevel[]=INVALID',
      'payloadType[$gt]=', 'analysisStatus=x', 'page=1e3', 'limit=1.5', 'page=99999999999']) {
      const res = await get(`/api/admin/scans?${q}`, true);
      assert.equal(res.status, 400, q);
    }
    assert.equal(s.calls.filter, undefined);
  } finally { s.restore(); }
});

test('HTTP surface: scans/analyze preflight and no stray 501s anywhere', async () => {
  for (const [m, p] of [['POST', '/api/scan/analyze'], ['GET', `/api/scan/${SAMPLE_ID}`], ['GET', '/api/admin/scans']]) {
    const res = await fetch(base + p, { method: m, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: m === 'POST' ? '{"payload":"x"}' : undefined });
    assert.notEqual(res.status, 501, p);
  }
});

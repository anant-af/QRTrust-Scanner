'use strict';

/**
 * INTEGRATION — complete QRTrust flow against a REAL MongoDB (run with the
 * replica set: `npm run test:mongo`, which sets REQUIRE_MONGO=1 REQUIRE_RS=rs0).
 *
 * REAL here: Express app, routes, auth, body limits, controllers, scan service,
 * threat matcher (the actual $or/$in Mongo query), Mongoose models, the
 * collection $jsonSchema validators (initDatabase), indexes, reports, audit.
 * Substituted: only the network edge of the URL inspector (local HTTP servers
 * + a DNS map, because tests must not need the internet) and the LLM provider.
 *
 * Skips (or FAILS when REQUIRE_MONGO=1) if MongoDB is unreachable.
 */

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/qrtrust_test';
require('./helpers/mongo').assertSafeTestDb();
process.env.JWT_SECRET = process.env.JWT_SECRET || 'x'.repeat(48);
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.RATE_LIMIT_MAX = '100000';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const bcrypt = require('bcrypt');
const mongoose = require('mongoose');
const { skipOrFail, assertReplicaSet } = require('./helpers/mongo');

test('INTEGRATION — scan flow with real MongoDB', async (t) => {
  // ── connect ────────────────────────────────────────────────────────────────
  mongoose.set('sanitizeFilter', true);   // same as config/db.js
  mongoose.set('strictQuery', true);
  let connected = false;
  try {
    await mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 4000 });
    connected = true;
  } catch (_) { /* handled below */ }
  if (!connected) {
    skipOrFail(t, 'MongoDB not available — skipping scan flow integration tests');
    return;
  }
  const setName = await assertReplicaSet(mongoose.connection);

  const { initDatabase } = require('../models/initDatabase');
  await initDatabase(mongoose.connection);   // creates collections + validators + indexes (NOT swallowed)

  const User = require('../models/User');
  const Scan = require('../models/Scan');
  const Report = require('../models/Report');
  const ThreatIndicator = require('../models/ThreatIndicator');
  const AuditEvent = require('../models/AuditEvent');
  const threatSvc = require('../services/threatService');
  const { issueToken } = require('../services/authService');
  const { inspectUrl } = require('../services/urlService');
  const { createScanService } = require('../services/analysisService');
  const scanController = require('../controllers/scanController');
  const app = require('../app');

  // ── local "internet" for the URL inspector ─────────────────────────────────
  let handler = (req, res) => res.end('ok');
  const origin = http.createServer((req, res) => handler(req, res));
  await new Promise((r) => origin.listen(0, '127.0.0.1', r));
  const originPort = origin.address().port;
  const NET = {
    lookup: async () => [{ address: '127.0.0.1', family: 4 }],
    classify: () => ({ safe: true, result: 'SAFE' }),
    allowedPorts: null,
  };
  let llmMode = 'ok';
  scanController.setScanService(createScanService({
    inspectUrl: (u) => inspectUrl(u, NET),
    generateExplanation: async () => {
      if (llmMode === 'throw') throw new Error('provider down');
      if (llmMode === 'null') return null;
      return { explanation: 'Explained.', keyFindings: ['a'], userAdvice: 'Careful.', generatedAt: new Date() };
    },
    llmEnabled: () => true,
    log: () => {},
  }));

  const api = http.createServer(app);
  await new Promise((r) => api.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${api.address().port}`;
  const site = (path) => `http://good.test:${originPort}${path}`;

  const actor = new mongoose.Types.ObjectId();
  const call = async (method, path, { body, token } = {}) => {
    const res = await fetch(base + path, {
      method,
      headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let json = null; try { json = await res.json(); } catch (_) { /* no body */ }
    return { status: res.status, json };
  };
  const scan = (payload) => call('POST', '/api/scan/analyze', { body: { payload } });

  const cleanup = async () => {
    for (const M of [Scan, Report, ThreatIndicator, AuditEvent, User]) await M.collection.deleteMany({});
  };
  await cleanup();

  // ── database shape ─────────────────────────────────────────────────────────
  await t.test('database: exactly five collections, approved indexes, validators present', async () => {
    const names = (await mongoose.connection.db.listCollections().toArray())
      .map((c) => c.name).filter((n) => !n.startsWith('system.')).sort();
    assert.deepEqual(names, ['auditEvents', 'reports', 'scans', 'threatIndicators', 'users']);
    const idx = await ThreatIndicator.collection.indexes();
    assert.ok(idx.some((i) => i.key.indicator === 1 && i.key.indicatorType === 1 && !i.unique), 'non-unique {indicator, indicatorType}');
    const infos = await mongoose.connection.db.listCollections({ name: 'scans' }).toArray();
    assert.ok(infos[0].options.validator && infos[0].options.validator.$jsonSchema, 'scans has a $jsonSchema validator');
    if (process.env.REQUIRE_RS) assert.equal(setName, process.env.REQUIRE_RS);
  });

  await t.test('transactions work on this deployment (replica set)', async () => {
    const session = await mongoose.startSession();
    try {
      await session.withTransaction(async () => {
        await AuditEvent.create([{ actorId: actor, action: 'LOGIN_SUCCESS', targetType: 'User', result: 'SUCCESS' }], { session });
        await session.abortTransaction();
      }).catch(() => {});
      assert.equal(await AuditEvent.countDocuments({ action: 'LOGIN_SUCCESS' }), 0, 'aborted transaction left nothing behind');
    } finally { await session.endSession(); }
  });

  // ── TEST 1: safe URL ───────────────────────────────────────────────────────
  let safeId;
  await t.test('SCENARIO 1 — safe URL → scan saved, retrievable, minimized, explained', async () => {
    const r = await scan(site('/welcome?session=SECRET123#frag'));
    assert.equal(r.status, 201, JSON.stringify(r.json));
    assert.equal(r.json.scan.riskLevel, 'NO_KNOWN_INDICATORS');
    assert.equal(r.json.scan.riskScore, 0);
    assert.equal(r.json.explanationStatus, 'GENERATED');
    safeId = r.json.scan.id;
    const raw = await Scan.collection.findOne({ _id: new mongoose.Types.ObjectId(safeId) });
    assert.equal(raw.minimizedTarget, site('/welcome'));
    assert.ok(!JSON.stringify(raw).includes('SECRET123'));
    assert.equal(raw.llmExplanation.explanation, 'Explained.');

    const pub = await call('GET', `/api/scan/${safeId}`);
    assert.equal(pub.status, 200);
    assert.equal(pub.json.scan.riskLevel, 'NO_KNOWN_INDICATORS');
    assert.equal(pub.json.scan.minimizedTarget, undefined);
  });

  // ── TEST 2: known malicious URL via REAL indicator documents ───────────────
  await t.test('SCENARIO 2 — VERIFIED+HIGH+ACTIVE indicator (real DB query) → CONFIRMED_THREAT; gate edge cases', async () => {
    const mk = (extra) => threatSvc.upsertIndicator({
      indicator: 'good.test', indicatorType: 'DOMAIN', provenance: 'integration-test',
      verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE', ...extra,
    }, actor);
    const { indicator } = await mk({});
    const r = await scan(site('/login'));
    assert.equal(r.json.scan.riskLevel, 'CONFIRMED_THREAT');
    assert.equal(r.json.scan.riskScore, 80);
    assert.deepEqual(r.json.scan.indicatorsFound, [String(indicator._id)]);
    const stored = await Scan.collection.findOne({ _id: new mongoose.Types.ObjectId(r.json.scan.id) });
    assert.equal(stored.riskLevel, 'CONFIRMED_THREAT');
    assert.ok(stored.indicatorsFound[0].equals(indicator._id));

    // sub-domain of an indicator domain
    const sub = await scan(`http://a.b.good.test:${originPort}/`);
    assert.equal(sub.json.scan.riskLevel, 'CONFIRMED_THREAT');

    // gate: downgrade confidence → SUSPICIOUS, never confirmed
    await threatSvc.updateIndicator(String(indicator._id), { confidence: 'MEDIUM' }, actor);
    const med = await scan(site('/login'));
    assert.equal(med.json.scan.riskLevel, 'SUSPICIOUS');
    assert.equal(med.json.scan.riskScore, 50);

    // gate: UNVERIFIED
    await threatSvc.updateIndicator(String(indicator._id), { verification: 'UNVERIFIED', confidence: 'HIGH' }, actor);
    const unv = await scan(site('/login'));
    assert.notEqual(unv.json.scan.riskLevel, 'CONFIRMED_THREAT');

    // back to confirmed, then disable → no longer matches
    await threatSvc.updateIndicator(String(indicator._id), { verification: 'VERIFIED', confidence: 'HIGH' }, actor);
    assert.equal((await scan(site('/login'))).json.scan.riskLevel, 'CONFIRMED_THREAT');
    await threatSvc.disableIndicator(String(indicator._id), actor);
    const off = await scan(site('/login'));
    assert.equal(off.json.scan.riskLevel, 'NO_KNOWN_INDICATORS');
    assert.equal(off.json.scan.indicatorsFound.length, 0);

    const disabled = await AuditEvent.findOne({ action: 'THREAT_DISABLED', targetId: indicator._id }).lean();
    assert.equal(disabled.metadata.previousStatus, 'ACTIVE', 'previousStatus fix holds against a real DB');
  });

  await t.test('exact URL indicators and redirect-hop indicators (real DB)', async () => {
    await ThreatIndicator.collection.deleteMany({});
    await threatSvc.upsertIndicator({ indicator: site('/phish'), indicatorType: 'URL', provenance: 't', verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE' }, actor);
    assert.equal((await scan(site('/phish?x=1'))).json.scan.riskLevel, 'CONFIRMED_THREAT');
    assert.equal((await scan(site('/fine'))).json.scan.riskLevel, 'NO_KNOWN_INDICATORS');

    await ThreatIndicator.collection.deleteMany({});
    await threatSvc.upsertIndicator({ indicator: 'landing.test', indicatorType: 'DOMAIN', provenance: 't', verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE' }, actor);
    handler = (req, res) => {
      if (req.url === '/r') { res.writeHead(302, { Location: `http://landing.test:${originPort}/p` }); return res.end(); }
      res.end('ok');
    };
    const r = await scan(site('/r'));
    assert.equal(r.json.scan.riskLevel, 'CONFIRMED_THREAT');
    handler = (req, res) => res.end('ok');
    await ThreatIndicator.collection.deleteMany({});
  });

  // ── TEST 3: UPI ────────────────────────────────────────────────────────────
  await t.test('SCENARIO 3 — UPI: clean, indicator-matched and invalid', async () => {
    const clean = await scan('upi://pay?pa=Merchant@OkAxis&pn=Merchant&am=100&cu=INR');
    assert.equal(clean.json.scan.riskLevel, 'NO_KNOWN_INDICATORS');
    assert.equal(clean.json.scan.minimizedTarget, 'merchant@okaxis');

    await threatSvc.upsertIndicator({ indicator: 'scammer@okaxis', indicatorType: 'UPI', provenance: 't', verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE' }, actor);
    const bad = await scan('upi://pay?pa=SCAMMER@okaxis&am=5');
    assert.equal(bad.json.scan.riskLevel, 'CONFIRMED_THREAT');
    assert.equal(bad.json.scan.riskScore, 80);

    const inv = await scan('upi://pay?pn=NoVpa');
    assert.equal(inv.status, 201);
    assert.equal(inv.json.scan.riskLevel, 'INVALID');
    assert.equal(inv.json.scan.riskScore, null);
    const raw = await Scan.collection.findOne({ _id: new mongoose.Types.ObjectId(inv.json.scan.id) });
    assert.equal(raw.riskScore, null);
    await ThreatIndicator.collection.deleteMany({});
  });

  // ── TEST 4: TEXT ───────────────────────────────────────────────────────────
  await t.test('SCENARIO 4 — TEXT: analysis, embedded indicators, PATTERN indicators', async () => {
    const plain = await scan('Welcome! Our Wi-Fi password is on the receipt.');
    assert.equal(plain.json.scan.riskLevel, 'NO_KNOWN_INDICATORS');
    assert.equal(plain.json.scan.minimizedTarget, null);
    assert.ok(!JSON.stringify(await Scan.collection.findOne({ _id: new mongoose.Types.ObjectId(plain.json.scan.id) })).includes('Welcome'));

    const sus = await scan('open javascript:alert(1)');
    assert.equal(sus.json.scan.riskLevel, 'SUSPICIOUS');

    await threatSvc.upsertIndicator({ indicator: 'evil.test', indicatorType: 'DOMAIN', provenance: 't', verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE' }, actor);
    await threatSvc.upsertIndicator({ indicator: 'lucky winner phrase', indicatorType: 'PATTERN', provenance: 't', verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE' }, actor);
    assert.equal((await scan('visit https://login.evil.test/x now')).json.scan.riskLevel, 'CONFIRMED_THREAT');
    assert.equal((await scan('You are a LUCKY WINNER PHRASE user')).json.scan.riskLevel, 'CONFIRMED_THREAT');
    await ThreatIndicator.collection.deleteMany({});
  });

  // ── TEST 5 + validation ────────────────────────────────────────────────────
  await t.test('SCENARIO 5 — malformed input: INVALID stored validly; bad requests stored nowhere', async () => {
    const before = await Scan.countDocuments();
    for (const p of ['http://', 'https://[::1']) {
      const r = await scan(p);
      assert.equal(r.status, 201);
      assert.equal(r.json.scan.riskLevel, 'INVALID');
    }
    assert.equal(await Scan.countDocuments(), before + 2);
    for (const bad of [{}, { payload: '' }, { payload: 5 }, { payload: [] }, { payload: 'x', qr_data: 'y' }]) {
      assert.equal((await call('POST', '/api/scan/analyze', { body: bad })).status, 400);
    }
    assert.equal((await call('POST', '/api/scan/analyze', { body: { payload: 'a'.repeat(9000) } })).status, 413);
    assert.equal(await Scan.countDocuments(), before + 2, 'rejected requests created no documents');
  });

  // ── TEST 6: LLM unavailable ────────────────────────────────────────────────
  await t.test('SCENARIO 6 — LLM down: identical deterministic result, explanation null', async () => {
    await threatSvc.upsertIndicator({ indicator: 'good.test', indicatorType: 'DOMAIN', provenance: 't', verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE' }, actor);
    const withLlm = await scan(site('/x'));
    for (const mode of ['throw', 'null']) {
      llmMode = mode;
      const r = await scan(site('/x'));
      assert.equal(r.status, 201);
      assert.equal(r.json.scan.riskLevel, withLlm.json.scan.riskLevel);
      assert.equal(r.json.scan.riskScore, withLlm.json.scan.riskScore);
      assert.equal(r.json.scan.llmExplanation, null);
      assert.equal(r.json.explanationStatus, 'UNAVAILABLE');
      const raw = await Scan.collection.findOne({ _id: new mongoose.Types.ObjectId(r.json.scan.id) });
      assert.ok(raw.llmExplanation == null);
    }
    llmMode = 'ok';
    await ThreatIndicator.collection.deleteMany({});
  });

  // ── TEST 7-10: URL security through the whole stack ────────────────────────
  await t.test('SCENARIOS 7-10 — SSRF / redirect-to-private / oversize / too-many-redirects (real inspector, real DB)', async () => {
    // production inspector, strict defaults: loopback & metadata IPs are refused without any connection
    scanController.setScanService(createScanService({ llmEnabled: () => false, generateExplanation: async () => null, log: () => {} }));
    for (const u of ['http://127.0.0.1/', 'http://169.254.169.254/latest/meta-data/', 'http://[::1]/', 'http://localhost/']) {
      const r = await scan(u);
      assert.equal(r.status, 201, u);
      assert.equal(r.json.scan.riskLevel, 'SUSPICIOUS', u);
      assert.ok(r.json.scan.riskScore >= 70, u);
      assert.ok(r.json.scan.evidence.some((e) => e.severity === 'CRITICAL'), u);
    }
    // back to the local-network inspector for the remaining checks
    scanController.setScanService(createScanService({
      inspectUrl: (u) => inspectUrl(u, NET), generateExplanation: async () => null, llmEnabled: () => false, log: () => {},
    }));
    handler = (req, res) => { const n = Number(req.url.replace('/n', '')) || 0; res.writeHead(302, { Location: `/n${n + 1}` }); res.end(); };
    const many = await scan(site('/n0'));
    assert.equal(many.json.scan.riskLevel, 'SUSPICIOUS');
    assert.equal(many.json.scan.riskScore, 25);
    handler = (req, res) => { res.writeHead(200); res.end(Buffer.alloc(200 * 1024, 97)); };
    const big = await scan(site('/big'));
    assert.equal(big.json.scan.riskScore, 15);
    handler = (req, res) => res.end('ok');
  });

  // ── Reports end-to-end ─────────────────────────────────────────────────────
  const adminDoc = await User.create({ passwordHash: await bcrypt.hash('Integration!Test99', 4), role: 'ADMIN', isActive: true });
  const token = issueToken(adminDoc);

  await t.test('reports: need a REAL scan, stay anonymous, are reviewed by an admin with an audit event', async () => {
    const missing = await call('POST', '/api/reports', { body: { scanId: new mongoose.Types.ObjectId().toString(), reason: 'looks wrong' } });
    assert.equal(missing.status, 404);

    const ok = await call('POST', '/api/reports', {
      body: { scanId: safeId, reason: 'False negative', description: 'This site is phishing', reporterId: 'x', email: 'a@b.c', userId: 'u', ip: '1.2.3.4' },
    });
    assert.equal(ok.status, 201, JSON.stringify(ok.json));
    const reportId = ok.json.report._id || ok.json.report.id;
    const raw = await Report.collection.findOne({ _id: new mongoose.Types.ObjectId(reportId) });
    for (const k of ['reporterId', 'email', 'userId', 'ip', 'ipAddress']) assert.equal(k in raw, false, `${k} must not be stored`);
    assert.equal(raw.status, 'OPEN');

    assert.equal((await call('GET', '/api/admin/reports')).status, 401);
    const review = await call('PATCH', `/api/admin/reports/${reportId}`, { body: { status: 'RESOLVED' }, token });
    assert.equal(review.status, 200, JSON.stringify(review.json));
    const audit = await AuditEvent.findOne({ action: 'REPORT_REVIEWED' }).lean();
    assert.ok(audit && String(audit.actorId) === String(adminDoc._id));
  });

  await t.test('admin scans list: 401 anonymous, 200 for ADMIN with filters over real data', async () => {
    assert.equal((await call('GET', '/api/admin/scans')).status, 401);
    const all = await call('GET', '/api/admin/scans?limit=100', { token });
    assert.equal(all.status, 200);
    assert.equal(all.json.total, await Scan.countDocuments());
    assert.ok(all.json.items.every((i, n, a) => n === 0 || new Date(a[n - 1].createdAt) >= new Date(i.createdAt)), 'newest first');
    const inv = await call('GET', '/api/admin/scans?riskLevel=INVALID', { token });
    assert.ok(inv.json.items.length > 0 && inv.json.items.every((i) => i.riskLevel === 'INVALID'));
    const injected = await call('GET', '/api/admin/scans?riskLevel[$ne]=INVALID', { token });
    assert.equal(injected.status, 400);
  });

  await t.test('schema validator rejects a forged confirmed-threat document at the database level', async () => {
    await assert.rejects(Scan.collection.insertOne({
      payloadType: 'URL', analysisStatus: 'COMPLETED', riskScore: 95, riskLevel: 'CONFIRMED_THREAT',
      minimizedTarget: 'https://x.test/', indicatorsFound: [], evidence: [], createdAt: new Date(), updatedAt: new Date(),
    }), /Document failed validation/);
  });

  // ── teardown ───────────────────────────────────────────────────────────────
  await cleanup();
  await new Promise((r) => api.close(r));
  await new Promise((r) => origin.close(r));
  await mongoose.disconnect();
});

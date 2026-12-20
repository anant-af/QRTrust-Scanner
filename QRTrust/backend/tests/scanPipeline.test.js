'use strict';

/**
 * End-to-end scan pipeline tests (no MongoDB required).
 *
 * What is REAL here: payload classifier, URL inspector (real sockets against
 * local servers), UPI parser, text analyzer, canonicalizer, candidate builder,
 * risk engine, evidence/indicator caps, response mapping, and the Mongoose
 * Scan schema + the MongoDB $jsonSchema validator applied to every document
 * the pipeline would persist.
 *
 * What is substituted (via the service's dependency seam):
 *   - the database round-trips (in-memory indicator table that mimics
 *     `status: ACTIVE` filtering and uses the REAL candidate/canonical keys;
 *     the actual Mongo query is covered by the rs0 integration test),
 *   - the LLM provider call,
 *   - DNS (maps fake hostnames to a local server) for the URL scenarios.
 * The same scenarios run against a REAL MongoDB in
 * tests/scanFlow.mongo.test.js.
 */

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const zlib = require('node:zlib');
const mongoose = require('mongoose');

const Scan = require('../models/Scan');
const schemas = require('../../../_unmapped_reference/mongoSchemas');
const { validate, objectIdStub } = require('./helpers/jsonSchemaEval');
const { createScanService, ScanError } = require('../services/analysisService');
const { inspectUrl } = require('../services/urlService');
const { buildCandidates } = require('../services/reputationService');
const { canonicalizeIndicator } = require('../services/indicatorCanonicalizer');
const { LIMITS } = require('../models/constants');

// â”€â”€ fixtures â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

let server; let port; let handler;
before(async () => {
  server = http.createServer((req, res) => handler(req, res));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(async () => { server.closeAllConnections?.(); await new Promise((r) => server.close(r)); });

const NET = {
  lookup: async () => [{ address: '127.0.0.1', family: 4 }],
  classify: () => ({ safe: true, result: 'SAFE' }),
  allowedPorts: null,
};

let indicators; // in-memory threatIndicators
let persisted;  // documents "written"
let explanationCalls;

function addIndicator(type, raw, { verification = 'VERIFIED', confidence = 'HIGH', status = 'ACTIVE' } = {}) {
  const c = canonicalizeIndicator(type, raw);
  assert.ok(c.ok, `fixture ${raw}`);
  const doc = { _id: new mongoose.Types.ObjectId(), indicator: c.canonical, indicatorType: type, verification, confidence, status };
  indicators.push(doc);
  return doc;
}

/** Mimics ThreatIndicator lookup using the REAL candidate keys. */
async function fakeFindMatches(input) {
  const c = buildCandidates(input);
  const out = indicators.filter((i) => i.status === 'ACTIVE' && (c[i.indicatorType] || []).includes(i.indicator));
  if (typeof input.text === 'string') {
    const h = input.text.toLowerCase();
    indicators.filter((i) => i.status === 'ACTIVE' && i.indicatorType === 'PATTERN' && h.includes(i.indicator))
      .forEach((i) => out.push(i));
  }
  return out;
}

function deepStub(v) {
  if (v instanceof mongoose.Types.ObjectId) return objectIdStub();
  if (Array.isArray(v)) return v.map(deepStub);
  if (v && typeof v === 'object' && !(v instanceof Date)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, deepStub(x)]));
  return v;
}

/** Persist = Mongoose schema validation + $jsonSchema validation, like the real DB. */
async function fakePersist(doc) {
  const m = new Scan(doc);
  await m.validate();                                   // throws on schema violation
  const plain = m.toObject();
  const now = new Date();
  const raw = { ...plain, createdAt: now, updatedAt: now };
  delete raw._id;
  assert.ok(validate(schemas.scans, deepStub(raw)), `MongoDB $jsonSchema must accept the document: ${JSON.stringify(raw).slice(0, 400)}`);
  persisted.push(JSON.parse(JSON.stringify(plain)));
  return m;
}

const GOOD_EXPLANATION = {
  explanation: 'Plain-language summary.', keyFindings: ['finding'], userAdvice: 'Be careful.', generatedAt: new Date(),
};

function svc(over = {}) {
  return createScanService({
    inspectUrl: (u) => inspectUrl(u, NET),
    findMatches: fakeFindMatches,
    persist: fakePersist,
    generateExplanation: async (ctx) => { explanationCalls.push(ctx); return GOOD_EXPLANATION; },
    llmEnabled: () => true,
    log: () => {},
    ...over,
  });
}

beforeEach(() => {
  indicators = []; persisted = []; explanationCalls = [];
  handler = (req, res) => res.end('ok');
});

const base = () => `http://good.test:${port}`;

// â”€â”€ TEST 1: safe URL â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

test('SCENARIO 1 â€” safe URL: inspect â†’ lookup â†’ risk â†’ explanation â†’ saved â†’ response', async () => {
  const r = await svc().analyze(`${base()}/welcome?session=SECRET123#top`);
  assert.equal(r.scan.payloadType, 'URL');
  assert.equal(r.scan.riskLevel, 'NO_KNOWN_INDICATORS');
  assert.equal(r.scan.riskScore, 0);
  assert.equal(r.scan.analysisStatus, 'COMPLETED');
  assert.equal(r.scan.minimizedTarget, `${base()}/welcome`);
  assert.equal(r.explanationStatus, 'GENERATED');
  assert.equal(r.scan.llmExplanation.explanation, GOOD_EXPLANATION.explanation);
  assert.equal(persisted.length, 1);
  const stored = JSON.stringify(persisted[0]);
  assert.ok(!stored.includes('SECRET123') && !stored.includes('session=') && !stored.includes('#top'), 'query/fragment never stored');
  assert.ok(!JSON.stringify(r).includes('SECRET123'));
  assert.ok(r.scan.id && /^[a-f0-9]{24}$/.test(r.scan.id));
});

// â”€â”€ TEST 2: known malicious URL â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

test('SCENARIO 2 â€” known malicious URL (VERIFIED+HIGH+ACTIVE domain) â†’ CONFIRMED_THREAT, explained, saved', async () => {
  const ind = addIndicator('DOMAIN', 'good.test');
  const r = await svc().analyze(`${base()}/login`);
  assert.equal(r.scan.riskLevel, 'CONFIRMED_THREAT');
  assert.equal(r.scan.riskScore, 80);
  assert.deepEqual(r.scan.indicatorsFound, [String(ind._id)]);
  const e = r.scan.evidence.find((x) => x.type === 'THREAT_INDICATOR');
  assert.equal(e.severity, 'CRITICAL');
  assert.equal(e.indicatorId, String(ind._id));
  assert.equal(r.explanationStatus, 'GENERATED');
  assert.equal(persisted[0].riskLevel, 'CONFIRMED_THREAT');
});

test('threat gate: only VERIFIED+HIGH+ACTIVE can confirm; everything else stays SUSPICIOUS/low', async () => {
  const cases = [
    [{ verification: 'VERIFIED', confidence: 'MEDIUM' }, 'SUSPICIOUS', 50],
    [{ verification: 'VERIFIED', confidence: 'LOW' }, 'SUSPICIOUS', 30],
    [{ verification: 'UNVERIFIED', confidence: 'HIGH' }, 'NO_KNOWN_INDICATORS', 10],
    [{ verification: 'VERIFIED', confidence: 'HIGH', status: 'INACTIVE' }, 'NO_KNOWN_INDICATORS', 0],
    [{ verification: 'VERIFIED', confidence: 'HIGH', status: 'EXPIRED' }, 'NO_KNOWN_INDICATORS', 0],
  ];
  for (const [flags, level, score] of cases) {
    indicators = [];
    addIndicator('DOMAIN', 'good.test', flags);
    const r = await svc().analyze(`${base()}/`);
    assert.equal(r.scan.riskLevel, level, JSON.stringify(flags));
    assert.equal(r.scan.riskScore, score, JSON.stringify(flags));
  }
});

test('threat match on parent domain and on a redirect hop', async () => {
  addIndicator('DOMAIN', 'good.test');
  const sub = await svc().analyze(`http://login.sub.good.test:${port}/x`);
  assert.equal(sub.scan.riskLevel, 'CONFIRMED_THREAT', 'indicator for parent domain matches subdomain');

  indicators = [];
  addIndicator('DOMAIN', 'evil-landing.test');
  handler = (req, res) => {
    if (req.url === '/r') { res.writeHead(302, { Location: `http://evil-landing.test:${port}/p` }); return res.end(); }
    res.end('ok');
  };
  const hop = await svc().analyze(`${base()}/r`);
  assert.equal(hop.scan.riskLevel, 'CONFIRMED_THREAT', 'indicator on the redirect destination applies');
  assert.equal(hop.scan.minimizedTarget, `${base()}/r`, 'stored target is the scanned URL');
});

test('threat match on exact URL indicator', async () => {
  addIndicator('URL', `${base()}/phish`);
  const r = await svc().analyze(`${base()}/phish?utm=1`);
  assert.equal(r.scan.riskLevel, 'CONFIRMED_THREAT');
  const clean = await svc().analyze(`${base()}/other`);
  assert.equal(clean.scan.riskLevel, 'NO_KNOWN_INDICATORS');
});

test('risk fields cannot be supplied by the client: only the payload string is used', async () => {
  const s = svc();
  const r = await s.analyze(`${base()}/`);
  assert.equal(r.scan.riskLevel, 'NO_KNOWN_INDICATORS');
  // the service signature takes exactly one argument; extra args are ignored
  const r2 = await s.analyze(`${base()}/`, { riskScore: 100, riskLevel: 'CONFIRMED_THREAT', hasConfirmedThreatIndicator: true });
  assert.equal(r2.scan.riskLevel, 'NO_KNOWN_INDICATORS');
});

// â”€â”€ TEST 3: UPI â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

test('SCENARIO 3 â€” UPI QR: parse â†’ lookup â†’ risk â†’ explanation â†’ saved', async () => {
  const r = await svc().analyze('upi://pay?pa=Merchant@OkAxis&pn=Merchant&am=100&cu=INR&tn=Order%20123');
  assert.equal(r.scan.payloadType, 'UPI');
  assert.equal(r.scan.riskLevel, 'NO_KNOWN_INDICATORS');
  assert.equal(r.scan.riskScore, 0);
  assert.equal(r.scan.minimizedTarget, 'merchant@okaxis', 'only the canonical VPA is kept');
  const stored = JSON.stringify(persisted[0]);
  assert.ok(!stored.includes('Order') && !stored.includes('am=') && !stored.includes('upi://'), 'no raw payload or params stored');
  assert.equal(r.explanationStatus, 'GENERATED');
});

test('UPI: VERIFIED+HIGH indicator â†’ CONFIRMED_THREAT, counted ONCE (80, not 160)', async () => {
  addIndicator('UPI', 'scammer@okaxis');
  const r = await svc().analyze('upi://pay?pa=SCAMMER@okaxis&pn=Cafe%20Coffee%20Day');
  assert.equal(r.scan.riskLevel, 'CONFIRMED_THREAT');
  assert.equal(r.scan.riskScore, 80);
  assert.equal(r.scan.indicatorsFound.length, 1);
});

test('UPI: suspicious VPA pattern â†’ SUSPICIOUS (+40), never confirmed without an indicator', async () => {
  const r = await svc().analyze('upi://pay?pa=refund12345@okaxis');
  assert.equal(r.scan.riskLevel, 'SUSPICIOUS');
  assert.equal(r.scan.riskScore, 40);
  assert.ok(r.scan.evidence.some((e) => e.source === 'UPI_PARSER' && e.severity === 'HIGH'));
});

test('UPI: malformed variants â†’ INVALID, persisted as valid INVALID documents (null score)', async () => {
  for (const bad of ['upi://pay?pn=NoVpa', 'upi://pay?pa=a@b&pa=c@d', 'upi://pay?pa=a@b&am=-5', 'upi://pay?pa=a@b%ZZ', 'upi://pay', 'upi://collect?pa=a@b', 'upi://pay?pa=not-a-vpa']) {
    const r = await svc().analyze(bad);
    assert.equal(r.scan.riskLevel, 'INVALID', bad);
    assert.equal(r.scan.riskScore, null, bad);
    assert.equal(r.scan.payloadType, 'UPI');
    assert.equal(r.scan.minimizedTarget, null);
    assert.equal(r.explanationStatus, 'NOT_APPLICABLE');
  }
  assert.equal(explanationCalls.length, 0, 'no LLM call for INVALID scans');
});

// â”€â”€ TEST 4: TEXT â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

test('SCENARIO 4 â€” TEXT QR: analyze â†’ risk â†’ saved (nothing from the text is stored)', async () => {
  const r = await svc().analyze('Welcome to our cafe! Wi-Fi: guest / password inside.');
  assert.equal(r.scan.payloadType, 'TEXT');
  assert.equal(r.scan.riskLevel, 'NO_KNOWN_INDICATORS');
  assert.equal(r.scan.minimizedTarget, null);
  assert.ok(!JSON.stringify(persisted[0]).includes('Welcome'));
});

test('TEXT: malicious scheme / patterns â†’ SUSPICIOUS (+20)', async () => {
  const r = await svc().analyze('tap here javascript:alert(document.cookie)');
  assert.equal(r.scan.riskLevel, 'SUSPICIOUS');
  assert.equal(r.scan.riskScore, 20);
  assert.ok(r.scan.evidence.some((e) => e.type === 'PAYLOAD_VALIDATION' && e.severity === 'CRITICAL'));
});

test('TEXT: embedded URL / VPA / PATTERN indicators are looked up (but URLs are never fetched)', async () => {
  let fetched = 0;
  const s = svc({ inspectUrl: async () => { fetched += 1; throw new Error('must not fetch'); } });
  addIndicator('DOMAIN', 'evil.test');
  const a = await s.analyze('Claim your prize at https://login.evil.test/win?x=1 now');
  assert.equal(a.scan.riskLevel, 'CONFIRMED_THREAT');
  indicators = [];
  addIndicator('UPI', 'scam@paytm');
  const b = await s.analyze('Pay to scam@paytm to receive refund');
  assert.equal(b.scan.riskLevel, 'CONFIRMED_THREAT');
  indicators = [];
  addIndicator('PATTERN', 'WINNER-SCAM-PHRASE');
  const c = await s.analyze('You are a winner-scam-phrase lucky user');
  assert.equal(c.scan.riskLevel, 'CONFIRMED_THREAT');
  assert.equal(fetched, 0);
});

// â”€â”€ TEST 5: malformed / rejected input â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

test('SCENARIO 5 â€” malformed QR: INVALID, no crash, valid document', async () => {
  for (const bad of ['http://', 'https://', 'http:// spaces only', 'https://[::1', 'HTTP://']) {
    const r = await svc().analyze(bad);
    assert.equal(r.scan.riskLevel, 'INVALID', bad);
    assert.equal(r.scan.riskScore, null);
    assert.equal(r.scan.minimizedTarget, null);
  }
  const t = await svc().analyze('\u0000\u0001 binary');
  assert.ok(['INVALID', 'SUSPICIOUS', 'NO_KNOWN_INDICATORS'].includes(t.scan.riskLevel));
});

test('input validation errors are rejected BEFORE anything is stored', async () => {
  const before = persisted.length;
  for (const [bad, status, code] of [
    [undefined, 400, 'PAYLOAD_REQUIRED'], [null, 400, 'PAYLOAD_REQUIRED'], [42, 400, 'PAYLOAD_REQUIRED'],
    [{}, 400, 'PAYLOAD_REQUIRED'], [['a'], 400, 'PAYLOAD_REQUIRED'], ['', 400, 'PAYLOAD_REQUIRED'], ['   \n\t ', 400, 'PAYLOAD_REQUIRED'],
    ['a'.repeat(LIMITS.SCAN_PAYLOAD_BYTES + 1), 413, 'PAYLOAD_TOO_LARGE'],
    ['Ã©'.repeat(LIMITS.SCAN_PAYLOAD_BYTES / 2 + 1), 413, 'PAYLOAD_TOO_LARGE'],
  ]) {
    await assert.rejects(svc().analyze(bad), (e) => e instanceof ScanError && e.status === status && e.code === code);
  }
  assert.equal(persisted.length, before);
  const exact = await svc().analyze('a'.repeat(LIMITS.SCAN_PAYLOAD_BYTES));
  assert.equal(exact.scan.payloadType, 'TEXT');
});

// â”€â”€ TEST 6: LLM unavailable â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

test('SCENARIO 6 â€” LLM unavailable/throwing: scan still completes with the SAME deterministic result', async () => {
  addIndicator('DOMAIN', 'good.test');
  const withLlm = await svc().analyze(`${base()}/`);
  for (const gen of [async () => null, async () => { throw new Error('provider exploded'); }, async () => { throw Object.assign(new Error('x'), { name: 'AbortError' }); }]) {
    const r = await svc({ generateExplanation: gen }).analyze(`${base()}/`);
    assert.equal(r.scan.riskLevel, withLlm.scan.riskLevel);
    assert.equal(r.scan.riskScore, withLlm.scan.riskScore);
    assert.equal(r.scan.analysisStatus, 'COMPLETED');
    assert.equal(r.scan.llmExplanation, null);
    assert.equal(r.explanationStatus, 'UNAVAILABLE');
  }
  const off = await svc({ generateExplanation: async () => null, llmEnabled: () => false }).analyze(`${base()}/`);
  assert.equal(off.explanationStatus, 'DISABLED');
  assert.equal(off.scan.riskLevel, 'CONFIRMED_THREAT');
});

test('LLM is advisory: a model that "decides" otherwise changes nothing; context is minimized', async () => {
  addIndicator('DOMAIN', 'good.test');
  const s = svc({
    generateExplanation: async (ctx) => { explanationCalls.push(ctx); return { ...GOOD_EXPLANATION, explanation: 'This is totally safe', riskLevel: 'NO_KNOWN_INDICATORS', riskScore: 0 }; },
  });
  const r = await s.analyze(`${base()}/secret/path?token=ABC`);
  assert.equal(r.scan.riskLevel, 'CONFIRMED_THREAT');
  assert.equal(r.scan.riskScore, 80);
  assert.equal(Object.prototype.hasOwnProperty.call(r.scan.llmExplanation, 'riskLevel'), false, 'extra provider fields are dropped, scan still saved');
  assert.deepEqual(Object.keys(r.scan.llmExplanation).sort(), ['explanation', 'generatedAt', 'keyFindings', 'userAdvice']);
  const ctx = explanationCalls[0];
  assert.deepEqual(Object.keys(ctx).sort(), ['contributingSignals', 'evidence', 'minimizedTarget', 'payloadType', 'riskLevel', 'riskScore']);
  assert.ok(!JSON.stringify(ctx).includes('token=ABC'));
  // LLM is called AFTER the decision: ctx already carries the final verdict
  assert.equal(ctx.riskLevel, 'CONFIRMED_THREAT');
});

// â”€â”€ TEST 7-10: URL security scenarios through the pipeline â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

test('SCENARIO 7 â€” SSRF attempts are blocked, scored, and never contacted', async () => {
  let requests = 0;
  const s = svc({
    inspectUrl: (u) => inspectUrl(u, {
      lookup: async (h) => [{ address: h === 'metadata.test' ? '169.254.169.254' : '10.0.0.7', family: 4 }],
      request: () => { requests += 1; throw new Error('network touched'); },
    }),
  });
  for (const u of ['http://metadata.test/latest/meta-data/', 'https://internal.corp.test/admin', 'http://127.0.0.1/', 'http://[::1]/', 'http://[::ffff:7f00:1]/', 'http://[64:ff9b::a00:1]/']) {
    const r = await s.analyze(u);
    assert.equal(r.scan.riskLevel, 'SUSPICIOUS', u);
    assert.ok(r.scan.riskScore >= 70 && r.scan.riskScore <= 79, `${u} â†’ ${r.scan.riskScore}`);
    assert.ok(r.scan.evidence.some((e) => e.severity === 'CRITICAL' && e.source === 'URL_INSPECTOR'));
  }
  assert.equal(requests, 0, 'no unsafe network request was ever made');
});

test('SCENARIO 8 â€” redirect to a private IP is blocked after the public hop', async () => {
  const s = svc({
    inspectUrl: (u) => inspectUrl(u, {
      lookup: async (h) => [{ address: h === 'public.test' ? '8.8.8.8' : '192.168.0.10', family: 4 }],
      request: (isHttps, o, cb) => {
        const { EventEmitter } = require('node:events');
        const req = new EventEmitter();
        req.setTimeout = () => req; req.destroy = () => {};
        req.end = () => setImmediate(() => { const res = new EventEmitter(); res.statusCode = 302; res.headers = { location: 'http://intranet.test/' }; res.destroy = () => {}; cb(res); });
        return req;
      },
      allowedPorts: undefined,
    }),
  });
  const r = await s.analyze('http://public.test/start');
  assert.equal(r.scan.riskLevel, 'SUSPICIOUS');
  assert.equal(r.scan.riskScore, 70);
  assert.ok(r.scan.evidence.some((e) => /private, loopback or reserved/.test(e.finding)));
});

test('SCENARIO 9 â€” oversized response is aborted and reported (anomaly, not a crash)', async () => {
  handler = (req, res) => { res.writeHead(200, { 'Content-Encoding': 'gzip' }); res.end(zlib.gzipSync(Buffer.alloc(10 * 1024 * 1024))); };
  const r = await svc().analyze(`${base()}/bomb`);
  assert.equal(r.scan.riskScore, 15);
  assert.equal(r.scan.riskLevel, 'NO_KNOWN_INDICATORS');
  assert.ok(r.scan.evidence.some((e) => /oversized response body/i.test(e.finding) && e.severity === 'MEDIUM'));
  assert.equal(r.scan.analysisStatus, 'COMPLETED');
});

test('SCENARIO 10 â€” too many redirects â†’ stopped and flagged (+25 â†’ SUSPICIOUS)', async () => {
  handler = (req, res) => { const n = Number(req.url.replace('/n', '')) || 0; res.writeHead(302, { Location: `/n${n + 1}` }); res.end(); };
  const r = await svc().analyze(`${base()}/n0`);
  assert.equal(r.scan.riskLevel, 'SUSPICIOUS');
  assert.equal(r.scan.riskScore, 25);
  assert.ok(r.scan.evidence.some((e) => e.type === 'REDIRECT' && /limit/i.test(e.finding)));
});

test('dangerous redirect (HTTPSâ†’HTTP downgrade style / non-http scheme) â†’ +60', async () => {
  handler = (req, res) => { res.writeHead(302, { Location: 'javascript:alert(1)' }); res.end(); };
  const r = await svc().analyze(`${base()}/x`);
  assert.equal(r.scan.riskScore, 60);
  assert.equal(r.scan.riskLevel, 'SUSPICIOUS');
});

test('score is clamped to 79 without a qualifying indicator (ssrf 70 + raw-IP anomaly 15 = 85 â†’ 79)', async () => {
  const r = await svc({ inspectUrl: (u) => inspectUrl(u, {}) }).analyze('http://127.0.0.1/');  // REAL classifier
  assert.equal(r.scan.riskScore, 79);
  assert.equal(r.scan.riskLevel, 'SUSPICIOUS');
});

test('score bands through the pipeline: confirmed threat + extra signals caps at 100', async () => {
  addIndicator('DOMAIN', 'good.test');
  handler = (req, res) => { res.writeHead(302, { Location: 'javascript:alert(1)' }); res.end(); };
  const r = await svc().analyze(`${base()}/x`);
  assert.equal(r.scan.riskScore, 100);
  assert.equal(r.scan.riskLevel, 'CONFIRMED_THREAT');
});

// â”€â”€ special states â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

test('DNS name not found, nothing else known â†’ UNKNOWN (null score)', async () => {
  const s = svc({ inspectUrl: (u) => inspectUrl(u, { lookup: async () => { throw Object.assign(new Error('x'), { code: 'ENOTFOUND' }); } }) });
  const r = await s.analyze('https://does-not-exist.test/a');
  assert.equal(r.scan.riskLevel, 'UNKNOWN');
  assert.equal(r.scan.riskScore, null);
  assert.equal(r.scan.analysisStatus, 'COMPLETED');
});

test('destination unreachable, nothing else known â†’ UNAVAILABLE / FAILED (null score)', async () => {
  const r = await svc().analyze('http://good.test:1/unreachable');
  assert.equal(r.scan.riskLevel, 'UNAVAILABLE');
  assert.equal(r.scan.riskScore, null);
  assert.equal(r.scan.analysisStatus, 'FAILED');
});

test('unresolvable destination that matches a threat indicator is still scored, not UNKNOWN', async () => {
  addIndicator('DOMAIN', 'does-not-exist.test');
  const s = svc({ inspectUrl: (u) => inspectUrl(u, { lookup: async () => { throw Object.assign(new Error('x'), { code: 'ENOTFOUND' }); } }) });
  const r = await s.analyze('https://does-not-exist.test/a');
  assert.equal(r.scan.riskLevel, 'CONFIRMED_THREAT');
});

test('threat database failure â†’ UNAVAILABLE (FAILED) but the scan is still recorded', async () => {
  const r = await svc({ findMatches: async () => { throw new Error('mongo down'); } }).analyze(`${base()}/`);
  assert.equal(r.scan.riskLevel, 'UNAVAILABLE');
  assert.equal(r.scan.riskScore, null);
  assert.equal(r.scan.analysisStatus, 'FAILED');
  assert.ok(r.scan.evidence.some((e) => /could not be consulted/.test(e.finding)));
});

test('threat database failure with an independent strong signal still scores that signal', async () => {
  const r = await svc({ inspectUrl: (u) => inspectUrl(u, {}), findMatches: async () => { throw new Error('mongo down'); } }).analyze('http://127.0.0.1/');
  assert.equal(r.scan.riskLevel, 'SUSPICIOUS');
});

// â”€â”€ persistence and limits â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

test('persistence failures: store down â†’ 503 ScanError; schema violation â†’ rethrown (500 path)', async () => {
  await assert.rejects(svc({ persist: async () => { throw new Error('connection lost'); } }).analyze('hello'),
    (e) => e instanceof ScanError && e.status === 503 && e.code === 'SCAN_STORE_UNAVAILABLE');
  const ve = new mongoose.Error.ValidationError();
  await assert.rejects(svc({ persist: async () => { throw ve; } }).analyze('hello'), (e) => e === ve);
});

test('evidence capped at 20 and indicatorsFound capped at 20 (highest severity kept)', async () => {
  for (let i = 0; i < 30; i += 1) addIndicator('DOMAIN', `d${i}.good.test`, { verification: 'VERIFIED', confidence: 'LOW' });
  const crit = addIndicator('DOMAIN', 'good.test');
  const names = Array.from({ length: 30 }, (_, i) => `d${i}.good.test`);
  const text = names.map((n) => `https://${n}/`).join(' ');
  // TEXT only extracts 5 URLs â†’ use a custom matcher returning many matches to hit the caps
  const many = indicators.slice();
  const r = await svc({ findMatches: async () => many }).analyze(`${base()}/`);
  assert.ok(r.scan.evidence.length <= LIMITS.EVIDENCE_MAX_ENTRIES);
  assert.ok(r.scan.indicatorsFound.length <= LIMITS.INDICATORS_FOUND_MAX_ENTRIES);
  assert.equal(r.scan.indicatorsFound[0], String(crit._id), 'qualifying indicator ranked first');
  assert.equal(r.scan.evidence[0].severity, 'CRITICAL');
  assert.equal(r.scan.riskLevel, 'CONFIRMED_THREAT');
  assert.ok(text.length > 0);
});

test('concurrency guard: beyond the limit â†’ 503 SERVICE_BUSY, counter always recovers', async () => {
  handler = () => { /* hang */ };
  const slow = svc({ maxConcurrent: 2, inspectUrl: (u) => inspectUrl(u, { ...NET, limits: { HOP_INACTIVITY_TIMEOUT_MS: 400 } }) });
  const p1 = slow.analyze(`${base()}/a`);
  const p2 = slow.analyze(`${base()}/b`);
  await new Promise((r) => setTimeout(r, 50));
  await assert.rejects(slow.analyze(`${base()}/c`), (e) => e instanceof ScanError && e.status === 503 && e.code === 'SERVICE_BUSY');
  await Promise.all([p1, p2]);
  assert.equal(slow._activeCount(), 0);
  handler = (req, res) => res.end('ok');
  const again = await slow.analyze(`${base()}/d`);
  assert.equal(again.scan.riskLevel, 'NO_KNOWN_INDICATORS');
});

test('every persisted document passes Mongoose AND $jsonSchema validation and contains no raw payload', async () => {
  const inputs = [`${base()}/p?a=1`, 'upi://pay?pa=a@okaxis&am=5', 'hello world', 'http://', 'upi://pay', 'javascript:alert(1)'];
  for (const i of inputs) await svc().analyze(i);
  assert.equal(persisted.length, inputs.length);
  for (const d of persisted) {
    assert.deepEqual(Object.keys(d).filter((k) => !['payloadType', 'analysisStatus', 'riskScore', 'riskLevel', 'minimizedTarget', 'indicatorsFound', 'evidence', 'llmExplanation', '_id', 'createdAt', 'updatedAt'].includes(k)), []);
  }
  const dump = JSON.stringify(persisted);
  for (const secret of ['a=1', 'hello world', 'alert(1)', 'am=5']) assert.ok(!dump.includes(secret), secret);
});

test('explanation whitelist: malformed / oversized provider objects never fail the scan', async () => {
  const cases = [
    [{ explanation: 'x'.repeat(9000), userAdvice: 'y'.repeat(9000), keyFindings: Array(40).fill('k'.repeat(900)) }, true],
    [{ explanation: '', userAdvice: 'x' }, false],
    [{ explanation: 'x' }, false],
    ['a string', false],
    [[], false],
    [{ explanation: 5, userAdvice: 'x' }, false],
  ];
  for (const [exp, expectOk] of cases) {
    const r = await svc({ generateExplanation: async () => exp }).analyze('hello');
    assert.equal(r.scan.riskLevel, 'NO_KNOWN_INDICATORS');
    assert.equal(!!r.scan.llmExplanation, expectOk);
    if (expectOk) {
      assert.ok(r.scan.llmExplanation.explanation.length <= LIMITS.LLM_EXPLANATION_MAX_CHARS);
      assert.ok(r.scan.llmExplanation.keyFindings.length <= LIMITS.LLM_KEY_FINDINGS_MAX_ENTRIES);
    }
  }
});

test('UPI: common PSP handles (@ybl, @paytm, @sbi) stay visible as evidence but do NOT score by themselves', async () => {
  for (const h of ['ybl', 'paytm', 'sbi', 'icici', 'upi']) {
    const r = await svc().analyze(`upi://pay?pa=cafe@${h}&pn=Cafe&am=120`);
    assert.equal(r.scan.riskLevel, 'NO_KNOWN_INDICATORS', h);
    assert.equal(r.scan.riskScore, 0, h);
    assert.ok(r.scan.evidence.some((e) => e.severity === 'HIGH' && /handle/.test(e.finding)), `${h}: warning evidence still shown`);
  }
});

test('UPI: handle heuristic + a real structural finding still scores (SUSPICIOUS 40)', async () => {
  const a = await svc().analyze('upi://pay?pa=refund12345@ybl');
  assert.equal(a.scan.riskScore, 40);
  const b = await svc().analyze('upi://pay?pa=cafe@ybl&pn=help%40paytm');
  assert.equal(b.scan.riskScore, 40);
  const c = await svc().analyze('upi://pay?pa=cafe@ybl&am=500000');
  assert.equal(c.scan.riskScore, 40);
});

test('UPI: a threat-indicator match on a PSP-handle VPA still confirms', async () => {
  addIndicator('UPI', 'scam@ybl');
  const r = await svc().analyze('upi://pay?pa=scam@ybl');
  assert.equal(r.scan.riskLevel, 'CONFIRMED_THREAT');
});

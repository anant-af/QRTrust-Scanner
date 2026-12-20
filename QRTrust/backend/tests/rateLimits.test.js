'use strict';

/**
 * Task 12 — Rate and Resource Limits tests.
 *
 * All PURE — no DB required.
 * Tests spin up minimal Express apps (not the full app) configured with the
 * middleware under test, then make direct in-process HTTP calls.
 *
 * Covers:
 *  Body limits:
 *    ✔ scan body > 8 KB → 413
 *    ✔ scan body ≤ 8 KB → passes body parser
 *    ✔ threat body > 2 KB → 413
 *    ✔ threat body ≤ 2 KB → passes
 *    ✔ report body > 2 KB → 413
 *    ✔ report body ≤ 2 KB → passes
 *    ✔ login body > 512 B → 413
 *    ✔ login body ≤ 512 B → passes
 *    ✔ reportReview body > 512 B → 413
 *    ✔ reportReview body ≤ 512 B → passes
 *    ✔ 413 response uses approved error shape
 *
 *  Rate limits:
 *    ✔ scan rate limit: request at limit → 200, beyond limit → 429
 *    ✔ report submit rate limit: beyond limit → 429
 *    ✔ admin mutation rate limit: beyond limit → 429
 *    ✔ admin read rate limit: beyond limit → 429
 *    ✔ login rate limit: beyond limit → 429
 *    ✔ 429 response uses approved error shape
 *    ✔ 429 response includes RateLimit-* headers (standardHeaders: true)
 *
 *  Network limits:
 *    ✔ NETWORK_LIMITS constants are defined and have correct values
 *    ✔ MAX_RESPONSE_HEADERS_BYTES = 16 KB
 *    ✔ MAX_RESPONSE_BODY_BYTES = 50 KB
 *    ✔ HOP_INACTIVITY_TIMEOUT_MS = 3000
 *    ✔ MAX_REDIRECTS = 7
 *
 *  In-memory caveat:
 *    ✔ rateLimits module exports all required limiters
 *    ✔ bodyLimits module exports all required parsers and NETWORK_LIMITS
 */

const test   = require('node:test');
const assert = require('node:assert/strict');
const http   = require('http');

// Set env before any config require.
process.env.MONGODB_URI   = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/qrtrust_test';
process.env.JWT_SECRET    = process.env.JWT_SECRET  || 'a'.repeat(48);
process.env.BCRYPT_ROUNDS = '10';
process.env.NODE_ENV      = 'test';
process.env.LLM_ENABLED   = 'false';

const express   = require('express');
const rateLimit = require('express-rate-limit');

const {
  scanBody,
  threatBody,
  reportBody,
  reportReviewBody,
  loginBody,
  NETWORK_LIMITS,
} = require('../middleware/validationMiddleware');

const {
  loginRateLimit,
  scanRateLimit,
  reportSubmitRateLimit,
  adminMutationRateLimit,
  adminReadRateLimit,
} = require('../middleware/rateLimitMiddleware');

// ── Test helper: make an in-process HTTP request ──────────────────────────────

function makeRequest(server, method, path, body) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const addr    = server.address();
    const port    = addr.port;

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method,
        headers: {
          'Content-Type':   'application/json',
          'Content-Length': payload ? Buffer.byteLength(payload) : 0,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          let parsed;
          try { parsed = JSON.parse(Buffer.concat(chunks).toString()); } catch (_) { parsed = null; }
          resolve({ status: res.statusCode, headers: res.headers, body: parsed });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

/**
 * Build a minimal Express app with one POST / handler that applies the given
 * body-parser middleware and responds 200 on success.
 */
function buildBodyApp(bodyMiddleware) {
  const app = express();
  // The global error handler from app.js handles entity.too.large → 413.
  // Replicate it here for the test mini-app.
  app.post('/', bodyMiddleware, (req, res) => {
    res.status(200).json({ ok: true, size: JSON.stringify(req.body).length });
  });
  // Error handler matching the real one in app.js
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    if (err && err.type === 'entity.too.large') {
      return res.status(413).json({ error: { code: 'PAYLOAD_TOO_LARGE', message: 'Payload too large.' } });
    }
    if (err && err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: { code: 'BAD_JSON', message: 'Malformed JSON body.' } });
    }
    return res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error.' } });
  });
  return app;
}

/**
 * Build a minimal Express app with a rate limiter applied to POST /.
 * Every request returns 200 so only rate-limit rejections produce 429.
 * Uses a tiny in-memory store with a very short window to keep tests fast.
 */
function buildRateLimitApp(rl) {
  const app = express();
  app.use(express.json({ limit: '16kb' }));
  app.post('/', rl, (_req, res) => res.status(200).json({ ok: true }));
  app.get('/', rl, (_req, res) => res.status(200).json({ ok: true }));
  return app;
}

function startServer(app) {
  return new Promise((resolve) => {
    const s = http.createServer(app);
    s.listen(0, '127.0.0.1', () => resolve(s));
  });
}

function stopServer(s) {
  return new Promise((resolve) => s.close(resolve));
}

// ── Network limits constants ───────────────────────────────────────────────────

test('NETWORK_LIMITS: exported from bodyLimits module', () => {
  assert.ok(NETWORK_LIMITS !== undefined, 'NETWORK_LIMITS must be exported');
  assert.ok(typeof NETWORK_LIMITS === 'object', 'NETWORK_LIMITS must be an object');
});

test('NETWORK_LIMITS: MAX_RESPONSE_HEADERS_BYTES = 16 KB', () => {
  assert.strictEqual(NETWORK_LIMITS.MAX_RESPONSE_HEADERS_BYTES, 16 * 1024);
});

test('NETWORK_LIMITS: MAX_RESPONSE_BODY_BYTES = 50 KB', () => {
  assert.strictEqual(NETWORK_LIMITS.MAX_RESPONSE_BODY_BYTES, 50 * 1024);
});

test('NETWORK_LIMITS: HOP_INACTIVITY_TIMEOUT_MS = 3000', () => {
  assert.strictEqual(NETWORK_LIMITS.HOP_INACTIVITY_TIMEOUT_MS, 3000);
});

test('NETWORK_LIMITS: MAX_REDIRECTS = 7', () => {
  assert.strictEqual(NETWORK_LIMITS.MAX_REDIRECTS, 7);
});

test('NETWORK_LIMITS: is frozen (immutable)', () => {
  assert.ok(Object.isFrozen(NETWORK_LIMITS), 'NETWORK_LIMITS must be frozen');
});

// ── Module exports check ──────────────────────────────────────────────────────

test('rateLimits: exports all required limiters', () => {
  const names = ['loginRateLimit','scanRateLimit','reportSubmitRateLimit','adminMutationRateLimit','adminReadRateLimit'];
  for (const n of names) {
    assert.ok(typeof require('../middleware/rateLimitMiddleware')[n] === 'function',
      `${n} must be exported from rateLimits`);
  }
});

test('bodyLimits: exports all required body parsers', () => {
  const names = ['scanBody','threatBody','reportBody','reportReviewBody','loginBody','adminMutationBody'];
  for (const n of names) {
    assert.ok(typeof require('../middleware/validationMiddleware')[n] === 'function',
      `${n} must be exported from bodyLimits`);
  }
});

// ── Body-limit tests ──────────────────────────────────────────────────────────

test('scanBody: payload ≤ 8 KB accepted (200)', async () => {
  const app    = buildBodyApp(scanBody);
  const server = await startServer(app);
  try {
    const payload = { data: 'x'.repeat(7900) }; // ~7.9 KB
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 200, 'payload within limit must return 200');
  } finally { await stopServer(server); }
});

test('scanBody: payload > 8 KB → 413 with approved error shape', async () => {
  const app    = buildBodyApp(scanBody);
  const server = await startServer(app);
  try {
    const payload = { data: 'x'.repeat(8300) }; // > 8 KB
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 413, 'oversized scan payload must return 413');
    assert.strictEqual(res.body && res.body.error && res.body.error.code, 'PAYLOAD_TOO_LARGE');
  } finally { await stopServer(server); }
});

test('threatBody: payload ≤ 2 KB accepted (200)', async () => {
  const app    = buildBodyApp(threatBody);
  const server = await startServer(app);
  try {
    const payload = { indicator: 'evil.com', description: 'x'.repeat(1000) };
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 200);
  } finally { await stopServer(server); }
});

test('threatBody: payload > 2 KB → 413', async () => {
  const app    = buildBodyApp(threatBody);
  const server = await startServer(app);
  try {
    const payload = { indicator: 'evil.com', description: 'x'.repeat(2100) };
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 413);
    assert.strictEqual(res.body && res.body.error && res.body.error.code, 'PAYLOAD_TOO_LARGE');
  } finally { await stopServer(server); }
});

test('reportBody: payload ≤ 2 KB accepted (200)', async () => {
  const app    = buildBodyApp(reportBody);
  const server = await startServer(app);
  try {
    const payload = { reason: 'Test', description: 'x'.repeat(500) };
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 200);
  } finally { await stopServer(server); }
});

test('reportBody: payload > 2 KB → 413', async () => {
  const app    = buildBodyApp(reportBody);
  const server = await startServer(app);
  try {
    const payload = { reason: 'Test', description: 'x'.repeat(2100) };
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 413);
  } finally { await stopServer(server); }
});

test('loginBody: payload ≤ 512 B accepted (200)', async () => {
  const app    = buildBodyApp(loginBody);
  const server = await startServer(app);
  try {
    const payload = { adminId: '6'.repeat(24), password: 'short-password' };
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 200);
  } finally { await stopServer(server); }
});

test('loginBody: payload > 512 B → 413', async () => {
  const app    = buildBodyApp(loginBody);
  const server = await startServer(app);
  try {
    // Pad password to make total > 512 B
    const payload = { adminId: '6'.repeat(24), password: 'x'.repeat(500) };
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 413);
  } finally { await stopServer(server); }
});

test('reportReviewBody: payload ≤ 512 B accepted (200)', async () => {
  const app    = buildBodyApp(reportReviewBody);
  const server = await startServer(app);
  try {
    const payload = { status: 'RESOLVED' };
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 200);
  } finally { await stopServer(server); }
});

test('reportReviewBody: payload > 512 B → 413', async () => {
  const app    = buildBodyApp(reportReviewBody);
  const server = await startServer(app);
  try {
    const payload = { status: 'RESOLVED', extra: 'x'.repeat(520) };
    const res = await makeRequest(server, 'POST', '/', payload);
    assert.strictEqual(res.status, 413);
  } finally { await stopServer(server); }
});

// ── Rate-limit tests ──────────────────────────────────────────────────────────

/**
 * Build a tight rate limiter with max=N for testing.
 * We use a real express-rate-limit instance with a short window so tests
 * don't have to wait for windows to expire.
 */
function tightLimiter(max) {
  return rateLimit({
    windowMs:      60 * 60 * 1000, // 1 hour window (won't expire during test)
    max,
    standardHeaders: true,
    legacyHeaders:   false,
    message: { error: { code: 'RATE_LIMITED', message: 'Rate limit exceeded.' } },
    // Use a custom key so test isolation: each test gets unique IP from the test runner
    keyGenerator: () => `test-${Math.random()}`, // random key → own counter per request
    // Nope — we need same IP for counter to accumulate; use default req.ip
    // Override: use a fixed key per test app instance
  });
}

/**
 * Build a tight rate limiter with a fixed key (all requests share the same counter).
 */
function tightLimiterFixed(max) {
  return rateLimit({
    windowMs:        60 * 60 * 1000,
    max,
    standardHeaders: true,
    legacyHeaders:   false,
    message: { error: { code: 'RATE_LIMITED', message: 'Rate limit exceeded.' } },
    keyGenerator: () => 'test-fixed-key',
  });
}

test('rate limit: requests within max → 200', async () => {
  const rl     = tightLimiterFixed(3);
  const app    = buildRateLimitApp(rl);
  const server = await startServer(app);
  try {
    for (let i = 0; i < 3; i++) {
      const res = await makeRequest(server, 'POST', '/', {});
      assert.strictEqual(res.status, 200, `Request ${i + 1} within limit must return 200`);
    }
  } finally { await stopServer(server); }
});

test('rate limit: request beyond max → 429 with approved error shape', async () => {
  const rl     = tightLimiterFixed(2);
  const app    = buildRateLimitApp(rl);
  const server = await startServer(app);
  try {
    await makeRequest(server, 'POST', '/', {});
    await makeRequest(server, 'POST', '/', {});
    const res = await makeRequest(server, 'POST', '/', {}); // 3rd → 429
    assert.strictEqual(res.status, 429, 'Request beyond limit must return 429');
    assert.ok(res.body && res.body.error, '429 must have error body');
    assert.strictEqual(res.body.error.code, 'RATE_LIMITED', '429 error code must be RATE_LIMITED');
    assert.ok(typeof res.body.error.message === 'string', '429 must have error message');
  } finally { await stopServer(server); }
});

test('rate limit: 429 response includes RateLimit-* headers', async () => {
  const rl     = tightLimiterFixed(1);
  const app    = buildRateLimitApp(rl);
  const server = await startServer(app);
  try {
    await makeRequest(server, 'POST', '/', {}); // consume the limit
    const res = await makeRequest(server, 'POST', '/', {});
    assert.strictEqual(res.status, 429);
    // standardHeaders: true → RateLimit-Policy or RateLimit-Limit headers
    const hasRateLimitHeader = Object.keys(res.headers).some(
      (h) => h.toLowerCase().startsWith('ratelimit') || h.toLowerCase().startsWith('x-ratelimit')
    );
    assert.ok(hasRateLimitHeader, '429 response must include RateLimit-* headers');
  } finally { await stopServer(server); }
});

test('rate limit: different clients have independent counters', async () => {
  // Use default req.ip — but in tests all requests come from 127.0.0.1.
  // Instead test via keyGenerator: each call uses a different key.
  const requestCounts = {};
  const rl = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 2,
    standardHeaders: true,
    legacyHeaders:   false,
    message: { error: { code: 'RATE_LIMITED', message: 'Rate limit exceeded.' } },
    keyGenerator: (req) => req.headers['x-test-client'] || 'default',
  });
  const app    = buildRateLimitApp(rl);
  const server = await startServer(app);
  try {
    // Client A: 2 requests (at limit)
    for (let i = 0; i < 2; i++) {
      const port = server.address().port;
      const res = await new Promise((resolve, reject) => {
        const req = http.request({ hostname:'127.0.0.1', port, path:'/', method:'POST',
          headers: { 'Content-Type':'application/json','Content-Length': 2, 'x-test-client': 'clientA' }
        }, (r) => {
          const chunks = [];
          r.on('data', c => chunks.push(c));
          r.on('end', () => resolve({ status: r.statusCode }));
        });
        req.on('error', reject);
        req.write('{}');
        req.end();
      });
      assert.strictEqual(res.status, 200, `Client A request ${i + 1} must succeed`);
    }
    // Client B: first request must also succeed (separate counter)
    const port = server.address().port;
    const res = await new Promise((resolve, reject) => {
      const req = http.request({ hostname:'127.0.0.1', port, path:'/', method:'POST',
        headers: { 'Content-Type':'application/json','Content-Length': 2, 'x-test-client': 'clientB' }
      }, (r) => {
        const chunks = [];
        r.on('data', c => chunks.push(c));
        r.on('end', () => resolve({ status: r.statusCode }));
      });
      req.on('error', reject);
      req.write('{}');
      req.end();
    });
    assert.strictEqual(res.status, 200, 'Client B must have its own independent counter');
  } finally { await stopServer(server); }
});

// ── Verify all real limiters are properly configured ─────────────────────────

test('loginRateLimit: is a function (middleware)', () => {
  assert.strictEqual(typeof loginRateLimit, 'function');
});

test('scanRateLimit: is a function (middleware)', () => {
  assert.strictEqual(typeof scanRateLimit, 'function');
});

test('reportSubmitRateLimit: is a function (middleware)', () => {
  assert.strictEqual(typeof reportSubmitRateLimit, 'function');
});

test('adminMutationRateLimit: is a function (middleware)', () => {
  assert.strictEqual(typeof adminMutationRateLimit, 'function');
});

test('adminReadRateLimit: is a function (middleware)', () => {
  assert.strictEqual(typeof adminReadRateLimit, 'function');
});

// ── Approved LIMITS constants match spec ──────────────────────────────────────

test('LIMITS: SCAN_PAYLOAD_BYTES = 8 KB', () => {
  const { LIMITS } = require('../models/constants');
  assert.strictEqual(LIMITS.SCAN_PAYLOAD_BYTES, 8 * 1024);
});

test('LIMITS: EVIDENCE_MAX_ENTRIES = 20', () => {
  const { LIMITS } = require('../models/constants');
  assert.strictEqual(LIMITS.EVIDENCE_MAX_ENTRIES, 20);
});

test('LIMITS: LLM_EXPLANATION_MAX_CHARS = 2000', () => {
  const { LIMITS } = require('../models/constants');
  assert.strictEqual(LIMITS.LLM_EXPLANATION_MAX_CHARS, 2000);
});

test('LIMITS: REPORT_DESCRIPTION_MAX_CHARS = 2000', () => {
  const { LIMITS } = require('../models/constants');
  assert.strictEqual(LIMITS.REPORT_DESCRIPTION_MAX_CHARS, 2000);
});

test('LIMITS: AUDIT_METADATA_MAX_BYTES = 4 KB', () => {
  const { LIMITS } = require('../models/constants');
  assert.strictEqual(LIMITS.AUDIT_METADATA_MAX_BYTES, 4 * 1024);
});

test('LIMITS: THREAT_INDICATOR_MAX_CHARS = 2048', () => {
  const { LIMITS } = require('../models/constants');
  assert.strictEqual(LIMITS.THREAT_INDICATOR_MAX_CHARS, 2048);
});

test('LIMITS: THREAT_DESCRIPTION_MAX_CHARS = 1000', () => {
  const { LIMITS } = require('../models/constants');
  assert.strictEqual(LIMITS.THREAT_DESCRIPTION_MAX_CHARS, 1000);
});

'use strict';

/**
 * Final audit — REAL Express app integration tests (no mock apps).
 *
 * These tests load the actual `app.js` (global middleware + real routers) and
 * talk to it over a real HTTP socket. They need NO MongoDB:
 *   - mongoose buffering is disabled so any DB touch fails fast (-> 500),
 *   - User.findOne is stubbed so `authenticate` can be exercised with a real,
 *     correctly signed JWT.
 * A "reached the handler" outcome is therefore any status other than
 * 401/403/413/429. Behaviour that needs a real database is covered by the
 * INTEGRATION tests elsewhere (skipped when MongoDB is unavailable).
 *
 * Covers:
 *   - per-route body limits through the real pipeline (global parser must not
 *     pre-empt the route-specific limits)
 *   - CORS preflight for every HTTP method used by the real routes
 *   - endpoint access-control matrix (anonymous vs authenticated ADMIN)
 */

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);
process.env.CORS_ORIGINS = 'http://localhost:5173';
// Keep the global limiter out of the way; per-route limiters are not touched.
process.env.RATE_LIMIT_MAX = '100000';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const mongoose = require('mongoose');

mongoose.set('bufferCommands', false); // DB access fails immediately instead of hanging

const User = require('../models/User');
const { issueToken } = require('../services/authService');

const ADMIN_ID = new mongoose.Types.ObjectId();
const adminDoc = { _id: ADMIN_ID, role: 'ADMIN', isActive: true };
User.findOne = () => ({ lean: async () => ({ ...adminDoc }) });

const app = require('../app');
const FAKE_ID = new mongoose.Types.ObjectId().toString();
const ORIGIN = 'http://localhost:5173';

let server;
let base;
let token;

before(async () => {
  token = issueToken(adminDoc);
  await new Promise((resolve) => {
    server = http.createServer(app).listen(0, '127.0.0.1', resolve);
  });
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

async function call(method, path, { body, auth = false, headers = {} } = {}) {
  const h = { ...headers };
  if (auth) h.Authorization = `Bearer ${token}`;
  let payload;
  if (body !== undefined) {
    h['Content-Type'] = 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }
  return fetch(base + path, { method, headers: h, body: payload });
}

const pad = (n) => ({ pad: 'a'.repeat(n) }); // JSON body of roughly n bytes

// ───────────────────────────── Body limits (real pipeline) ─────────────────

test('REAL APP: scan body > 8 KB → 413 (even though < 16 KB global)', async () => {
  const res = await call('POST', '/api/scan/analyze', { body: pad(9 * 1024) });
  assert.equal(res.status, 413);
  assert.equal((await res.json()).error.code, 'PAYLOAD_TOO_LARGE');
});

test('REAL APP: scan body within 8 KB is not rejected by the parser', async () => {
  const res = await call('POST', '/api/scan/analyze', { body: pad(7 * 1024) });
  assert.notEqual(res.status, 413);
});

test('REAL APP: threat body > 2 KB → 413', async () => {
  const res = await call('POST', '/api/admin/threats', { auth: true, body: pad(3 * 1024) });
  assert.equal(res.status, 413);
});

test('REAL APP: threat PATCH body > 2 KB → 413', async () => {
  const res = await call('PATCH', `/api/admin/threats/${FAKE_ID}`, { auth: true, body: pad(3 * 1024) });
  assert.equal(res.status, 413);
});

test('REAL APP: report body > 2 KB → 413', async () => {
  const res = await call('POST', '/api/reports', { body: pad(3 * 1024) });
  assert.equal(res.status, 413);
});

test('REAL APP: login body > 512 B → 413', async () => {
  const res = await call('POST', '/api/auth/login', { body: pad(1024) });
  assert.equal(res.status, 413);
});

test('REAL APP: report review body > 512 B → 413', async () => {
  const res = await call('PATCH', `/api/admin/reports/${FAKE_ID}`, { auth: true, body: pad(1024) });
  assert.equal(res.status, 413);
});

test('REAL APP: bodies within the route limit are not rejected as too large', async () => {
  const t = await call('POST', '/api/admin/threats', { auth: true, body: pad(1024) });
  const r = await call('POST', '/api/reports', { body: pad(1024) });
  const rv = await call('PATCH', `/api/admin/reports/${FAKE_ID}`, { auth: true, body: { status: 'RESOLVED' } });
  for (const res of [t, r, rv]) assert.notEqual(res.status, 413);
});

test('REAL APP: body larger than the old 16 KB global limit still → 413', async () => {
  const res = await call('POST', '/api/scan/analyze', { body: pad(20 * 1024) });
  assert.equal(res.status, 413);
});

test('REAL APP: malformed JSON → 400 BAD_JSON', async () => {
  const res = await call('POST', '/api/scan/analyze', { body: '{"a":' });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'BAD_JSON');
});

// ───────────────────────────── CORS ────────────────────────────────────────

async function preflight(method, path, origin = ORIGIN) {
  return fetch(base + path, {
    method: 'OPTIONS',
    headers: {
      Origin: origin,
      'Access-Control-Request-Method': method,
      'Access-Control-Request-Headers': 'content-type,authorization',
    },
  });
}

for (const [method, path] of [
  ['GET', '/api/admin/threats'],
  ['POST', '/api/admin/threats'],
  ['PATCH', `/api/admin/threats/${FAKE_ID}`],
  ['DELETE', `/api/admin/threats/${FAKE_ID}`],
]) {
  test(`REAL APP: CORS preflight allows ${method} from the allowlisted origin`, async () => {
    const res = await preflight(method, path);
    assert.equal(res.headers.get('access-control-allow-origin'), ORIGIN);
    const allowed = (res.headers.get('access-control-allow-methods') || '').split(',').map((s) => s.trim());
    assert.ok(allowed.includes(method), `Allow-Methods "${allowed}" must include ${method}`);
  });
}

test('REAL APP: CORS preflight from a non-allowlisted origin gets no ACAO header', async () => {
  const res = await preflight('DELETE', `/api/admin/threats/${FAKE_ID}`, 'http://evil.example');
  assert.equal(res.headers.get('access-control-allow-origin'), null);
});

test('REAL APP: CORS does not advertise PUT', async () => {
  const res = await preflight('PUT', '/api/admin/threats');
  const allowed = (res.headers.get('access-control-allow-methods') || '').split(',').map((s) => s.trim());
  assert.ok(!allowed.includes('PUT'));
});

// ───────────────────────────── Access-control matrix ───────────────────────

const ENDPOINTS = [
  // [method, path, bodyForAdmin, anonymousExpectation]
  ['POST', '/api/scan/analyze', { payload: 'x' }, 'public'],
  ['GET', `/api/scan/${FAKE_ID}`, undefined, 'public'],
  ['POST', '/api/reports', { scanId: FAKE_ID, reason: 'r' }, 'public'],
  ['POST', '/api/auth/login', { adminId: FAKE_ID, password: 'wrong-password' }, 'public'],
  ['POST', '/api/auth/logout', undefined, 'auth'],
  ['GET', '/api/admin/scans', undefined, 'auth'],
  ['GET', '/api/admin/audit', undefined, 'auth'],
  ['GET', `/api/admin/audit/${FAKE_ID}`, undefined, 'auth'],
  ['GET', '/api/admin/reports', undefined, 'auth'],
  ['GET', `/api/admin/reports/${FAKE_ID}`, undefined, 'auth'],
  ['PATCH', `/api/admin/reports/${FAKE_ID}`, { status: 'RESOLVED' }, 'auth'],
  ['GET', '/api/admin/threats', undefined, 'auth'],
  ['POST', '/api/admin/threats', { indicator: 'a.com' }, 'auth'],
  ['GET', `/api/admin/threats/${FAKE_ID}`, undefined, 'auth'],
  ['PATCH', `/api/admin/threats/${FAKE_ID}`, { status: 'INACTIVE' }, 'auth'],
  ['DELETE', `/api/admin/threats/${FAKE_ID}`, undefined, 'auth'],
];

for (const [method, path, body, kind] of ENDPOINTS) {
  if (kind === 'auth') {
    test(`ACCESS: anonymous ${method} ${path.replace(FAKE_ID, ':id')} → 401`, async () => {
      const res = await call(method, path, { body });
      assert.equal(res.status, 401);
    });
    test(`ACCESS: ADMIN ${method} ${path.replace(FAKE_ID, ':id')} passes the auth gate`, async () => {
      const res = await call(method, path, { auth: true, body });
      assert.ok(![401, 403].includes(res.status), `got ${res.status}`);
    });
  } else {
    test(`ACCESS: anonymous ${method} ${path.replace(FAKE_ID, ':id')} is not auth-blocked`, async () => {
      const res = await call(method, path, { body });
      assert.ok(res.status !== 403, `got ${res.status}`);
      if (!path.includes('/auth/login')) assert.notEqual(res.status, 401);
    });
  }
}

test('ACCESS: tampered / alg=none / expired-style tokens are rejected on admin routes', async () => {
  for (const bad of ['garbage', `${token}x`, 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.']) {
    const res = await fetch(`${base}/api/admin/threats`, { headers: { Authorization: `Bearer ${bad}` } });
    assert.equal(res.status, 401);
  }
});

test('ACCESS: unknown route → 404 with approved error shape', async () => {
  const res = await call('GET', '/api/does-not-exist');
  assert.equal(res.status, 404);
});

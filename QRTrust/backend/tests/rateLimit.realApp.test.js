'use strict';

/** Rate limiting through the REAL app, default config (TRUST_PROXY=0): X-Forwarded-For is NOT trusted. */

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);
process.env.RATE_LIMIT_MAX = '100000';
delete process.env.TRUST_PROXY;

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const mongoose = require('mongoose');
mongoose.set('bufferCommands', false);

const scanController = require('../controllers/scanController');
scanController.setScanService({ analyze: async () => ({ scan: { id: 'x' }, explanationStatus: 'DISABLED' }) });
const app = require('../app');

let server; let base;
before(async () => { await new Promise((r) => { server = http.createServer(app).listen(0, '127.0.0.1', r); }); base = `http://127.0.0.1:${server.address().port}`; });
after(async () => { await new Promise((r) => server.close(r)); });

const send = (path, body, headers = {}) => fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });

test('scan: 30 requests/min per client, 31st → 429 with approved error shape', async () => {
  let last;
  for (let i = 0; i < 30; i += 1) { last = await send('/api/scan/analyze', { payload: 'x' }); assert.equal(last.status, 201, `req ${i + 1}`); }
  last = await send('/api/scan/analyze', { payload: 'x' });
  assert.equal(last.status, 429);
  assert.equal((await last.json()).error.code, 'RATE_LIMITED');
});

test('TRUST_PROXY=0: spoofed X-Forwarded-For does NOT reset or bypass the limit', async () => {
  for (let i = 0; i < 5; i += 1) {
    const res = await send('/api/scan/analyze', { payload: 'x' }, { 'X-Forwarded-For': `203.0.113.${i + 1}` });
    assert.equal(res.status, 429, 'still limited — header ignored');
  }
});

test('login: 10 attempts per window, 11th → 429 (spoofed XFF ignored)', async () => {
  const id = new mongoose.Types.ObjectId().toString();
  const statuses = [];
  for (let i = 0; i < 12; i += 1) {
    const res = await send('/api/auth/login', { adminId: id, password: 'wrong-password' }, { 'X-Forwarded-For': `198.51.100.${i + 1}` });
    statuses.push(res.status);
  }
  assert.equal(statuses.filter((s) => s === 429).length >= 2, true, JSON.stringify(statuses));
  assert.ok(!statuses.slice(0, 10).includes(429), 'first 10 attempts are processed');
});

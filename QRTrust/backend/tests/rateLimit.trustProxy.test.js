'use strict';

/** TRUST_PROXY=1 (Render): the client address comes from the proxy-appended X-Forwarded-For entry only. */

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);
process.env.RATE_LIMIT_MAX = '100000';
process.env.TRUST_PROXY = '1';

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

const scan = (xff) => fetch(`${base}/api/scan/analyze`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': xff }, body: '{"payload":"x"}' });

test('behind 1 trusted proxy: each real client has its own bucket', async () => {
  for (let i = 0; i < 30; i += 1) assert.equal((await scan('198.51.100.7')).status, 201);
  assert.equal((await scan('198.51.100.7')).status, 429, 'client A exhausted');
  assert.equal((await scan('198.51.100.8')).status, 201, 'client B unaffected (not collapsed onto the proxy IP)');
});

test('behind 1 trusted proxy: client-supplied leftmost XFF entries cannot dodge the limit', async () => {
  // A real proxy appends the true client address as the RIGHTMOST entry.
  for (let i = 0; i < 30; i += 1) assert.equal((await scan(`spoof-${i}, 198.51.100.50`)).status, 201);
  assert.equal((await scan('another-spoof, 198.51.100.50')).status, 429);
  assert.equal((await scan('1.2.3.4, 198.51.100.50')).status, 429);
});

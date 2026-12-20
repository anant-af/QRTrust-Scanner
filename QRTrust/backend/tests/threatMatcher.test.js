'use strict';

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);

const { test } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const ThreatIndicator = require('../models/ThreatIndicator');
const { buildCandidates, parentDomains, findMatches } = require('../services/reputationService');

test('parentDomains: subdomain chain, IP literals exact only, never the bare TLD', () => {
  assert.deepEqual(parentDomains('a.b.evil.com'), ['a.b.evil.com', 'b.evil.com', 'evil.com']);
  assert.deepEqual(parentDomains('evil.com'), ['evil.com']);
  assert.deepEqual(parentDomains('localhost'), ['localhost']);
  assert.deepEqual(parentDomains('93.184.216.34'), ['93.184.216.34']);
});

test('buildCandidates: canonical keys (same canonicalizer as storage), de-duplicated, bounded', () => {
  const c = buildCandidates({
    urls: ['HTTPS://Example.COM/Path', 'https://example.com/Path'],
    hosts: ['Login.Example.COM', 'login.example.com'],
    upis: ['Shop@OkAxis', 'shop@okaxis'],
  });
  assert.equal(c.URL.length, 1);
  assert.deepEqual(c.DOMAIN, ['login.example.com', 'example.com']);
  assert.deepEqual(c.UPI, ['shop@okaxis']);
  const many = buildCandidates({ hosts: Array.from({ length: 100 }, (_, i) => `h${i}.example.com`) });
  assert.ok(many.DOMAIN.length <= 40);
});

test('buildCandidates: IDN hosts and garbage never throw', () => {
  const c = buildCandidates({ hosts: ['bücher.de', '', 'a..b', 'x y'], urls: ['not a url', ''], upis: ['nope', ''] });
  assert.ok(c.DOMAIN.includes('xn--bcher-kva.de'));
  assert.deepEqual(c.UPI, []);
});

test('findMatches: query is ACTIVE-only, uses trusted $in, survives sanitizeFilter, bounded', async () => {
  mongoose.set('sanitizeFilter', true);
  const captured = [];
  const origFind = ThreatIndicator.find;
  ThreatIndicator.find = function patched(filter) {
    const q = origFind.call(this, filter);
    q.lean = () => ({ then: (res) => { q._castConditions(); captured.push({ filter: q.getFilter(), err: q.error() }); return Promise.resolve([]).then(res); } });
    q.select = () => q; q.limit = () => q;
    return q;
  };
  try {
    await findMatches({ urls: ['https://evil.test/a'], hosts: ['x.evil.test'], upis: ['a@okaxis'], text: 'hello' });
  } finally {
    ThreatIndicator.find = origFind;
    mongoose.set('sanitizeFilter', false);
  }
  assert.equal(captured.length, 2, 'one batched query + one PATTERN query for TEXT');
  const f = captured[0].filter;
  assert.ok(!captured[0].err, String(captured[0].err));
  assert.equal(f.status, 'ACTIVE');
  const clauses = Object.fromEntries(f.$or.map((c) => [c.indicatorType, c.indicator]));
  assert.deepEqual(Object.keys(clauses).sort(), ['DOMAIN', 'UPI', 'URL']);
  assert.deepEqual(clauses.DOMAIN.$in, ['x.evil.test', 'evil.test']);
  assert.ok(!('$eq' in clauses.DOMAIN), '$in must not be neutralised by sanitizeFilter');
  assert.equal(captured[1].filter.indicatorType, 'PATTERN');
  assert.equal(captured[1].filter.status, 'ACTIVE');
});

test('findMatches: nothing to look up → no database query at all', async () => {
  const orig = ThreatIndicator.find;
  let calls = 0;
  ThreatIndicator.find = () => { calls += 1; throw new Error('should not query'); };
  try {
    const r = await findMatches({ urls: [], hosts: [], upis: [], text: null });
    assert.deepEqual(r, []);
  } finally { ThreatIndicator.find = orig; }
  assert.equal(calls, 0);
});

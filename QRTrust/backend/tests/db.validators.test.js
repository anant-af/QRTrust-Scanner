'use strict';

const test = require('node:test');
const assert = require('node:assert');
const v = require('../models/validators');

const GOOD_HASH = '$2b$12$' + 'a'.repeat(53);

test('bcrypt hash validator', () => {
  assert.ok(v.isBcryptHash(GOOD_HASH));
  assert.ok(v.isBcryptHash('$2a$10$' + 'Z./9'.repeat(13) + 'a'));
  assert.ok(!v.isBcryptHash('plaintext-password'));
  assert.ok(!v.isBcryptHash('$2b$12$short'));
  assert.ok(!v.isBcryptHash('$2b$99$' + 'a'.repeat(53)));
  assert.ok(!v.isBcryptHash(null));
  assert.ok(!v.isBcryptHash(undefined));
});

test('minimized URL must be exactly origin + pathname', () => {
  assert.ok(v.isMinimizedUrl('https://example.com/path/a'));
  assert.ok(v.isMinimizedUrl('http://example.com/'));
  assert.ok(v.isMinimizedUrl('https://example.com:8443/x'));
  assert.ok(v.isMinimizedUrl('https://example.com/@user')); // '@' in a path is fine
});

test('minimized URL rejects query, fragment, credentials, bare ?/#', () => {
  assert.ok(!v.isMinimizedUrl('https://example.com/p?token=abc'));
  assert.ok(!v.isMinimizedUrl('https://example.com/p#frag'));
  assert.ok(!v.isMinimizedUrl('https://user:pw@example.com/p'));
  assert.ok(!v.isMinimizedUrl('https://user@example.com/p'));
  assert.ok(!v.isMinimizedUrl('https://@example.com/p'));
  assert.ok(!v.isMinimizedUrl('https://example.com/p?'));
  assert.ok(!v.isMinimizedUrl('https://example.com/p#'));
});

test('minimized URL rejects non-normalized, non-http, malformed, whitespace', () => {
  assert.ok(!v.isMinimizedUrl('HTTPS://EXAMPLE.COM/p'));
  assert.ok(!v.isMinimizedUrl('https://example.com')); // origin+pathname is "https://example.com/"
  assert.ok(!v.isMinimizedUrl('javascript:alert(1)'));
  assert.ok(!v.isMinimizedUrl('ftp://example.com/x'));
  assert.ok(!v.isMinimizedUrl('not a url'));
  assert.ok(!v.isMinimizedUrl('https://example.com/a b'));
  assert.ok(!v.isMinimizedUrl(42));
});

test('url-without-sensitive-parts (indicators) allows non-normalized but not query/fragment/creds', () => {
  assert.ok(v.isUrlWithoutSensitiveParts('https://evil.example/login'));
  assert.ok(!v.isUrlWithoutSensitiveParts('https://evil.example/login?x=1'));
  assert.ok(!v.isUrlWithoutSensitiveParts('https://evil.example/#a'));
  assert.ok(!v.isUrlWithoutSensitiveParts('https://u:p@evil.example/'));
});

test('canonical DOMAIN validator', () => {
  assert.ok(v.isCanonicalDomain('evil.example.com'));
  assert.ok(v.isCanonicalDomain('xn--bcher-kva.example'));
  assert.ok(!v.isCanonicalDomain('Evil.Example.com'));
  assert.ok(!v.isCanonicalDomain('evil.example.com.'));
  assert.ok(!v.isCanonicalDomain('.evil.example.com'));
  assert.ok(!v.isCanonicalDomain('evil.com/path'));
  assert.ok(!v.isCanonicalDomain('evil.com:8080'));
  assert.ok(!v.isCanonicalDomain('user@evil.com'));
  assert.ok(!v.isCanonicalDomain('evil .com'));
  assert.ok(!v.isCanonicalDomain(''));
});

test('risk score consistency', () => {
  for (const level of ['UNKNOWN', 'UNAVAILABLE', 'INVALID']) {
    assert.ok(v.isRiskScoreConsistent(level, null));
    assert.ok(v.isRiskScoreConsistent(level, undefined));
    assert.ok(!v.isRiskScoreConsistent(level, 0));
    assert.ok(!v.isRiskScoreConsistent(level, 50));
  }
  assert.ok(v.isRiskScoreConsistent('NO_KNOWN_INDICATORS', 0));
  assert.ok(v.isRiskScoreConsistent('NO_KNOWN_INDICATORS', 19));
  assert.ok(!v.isRiskScoreConsistent('NO_KNOWN_INDICATORS', 20));
  assert.ok(!v.isRiskScoreConsistent('NO_KNOWN_INDICATORS', null));
  assert.ok(v.isRiskScoreConsistent('SUSPICIOUS', 20));
  assert.ok(v.isRiskScoreConsistent('SUSPICIOUS', 79));
  assert.ok(!v.isRiskScoreConsistent('SUSPICIOUS', 80));
  assert.ok(!v.isRiskScoreConsistent('SUSPICIOUS', 19));
  assert.ok(v.isRiskScoreConsistent('CONFIRMED_THREAT', 80));
  assert.ok(v.isRiskScoreConsistent('CONFIRMED_THREAT', 100));
  assert.ok(!v.isRiskScoreConsistent('CONFIRMED_THREAT', 79));
  assert.ok(!v.isRiskScoreConsistent('CONFIRMED_THREAT', 101));
  assert.ok(!v.isRiskScoreConsistent('SUSPICIOUS', NaN));
  assert.ok(!v.isRiskScoreConsistent('SUSPICIOUS', Infinity));
});

test('CONFIRMED_THREAT gate requires VERIFIED + HIGH + ACTIVE', () => {
  const base = { verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE' };
  assert.ok(v.qualifiesForConfirmedThreat(base));
  assert.ok(!v.qualifiesForConfirmedThreat({ ...base, verification: 'UNVERIFIED' }));
  assert.ok(!v.qualifiesForConfirmedThreat({ ...base, confidence: 'MEDIUM' }));
  assert.ok(!v.qualifiesForConfirmedThreat({ ...base, confidence: 'LOW' }));
  assert.ok(!v.qualifiesForConfirmedThreat({ ...base, status: 'INACTIVE' }));
  assert.ok(!v.qualifiesForConfirmedThreat({ ...base, status: 'EXPIRED' }));
  assert.ok(!v.qualifiesForConfirmedThreat({}));
  assert.ok(!v.qualifiesForConfirmedThreat(null));
});

test('audit metadata: plain object, <= 4 KB, no $/. keys', () => {
  assert.ok(v.isValidAuditMetadata(undefined));
  assert.ok(v.isValidAuditMetadata({ reason: 'ok', n: 1, nested: { a: [1, 2] } }));
  assert.ok(!v.isValidAuditMetadata(null));
  assert.ok(!v.isValidAuditMetadata('string'));
  assert.ok(!v.isValidAuditMetadata([1, 2]));
  assert.ok(!v.isValidAuditMetadata({ $where: '1' }));
  assert.ok(!v.isValidAuditMetadata({ nested: { 'a.b': 1 } }));
  assert.ok(!v.isValidAuditMetadata(JSON.parse('{"__proto__": {"x": 1}}')));
  assert.ok(v.isValidAuditMetadata({ s: 'x'.repeat(4000) }));
  assert.ok(!v.isValidAuditMetadata({ s: 'x'.repeat(4097) }));
  const circular = {}; circular.self = circular;
  assert.ok(!v.isValidAuditMetadata(circular));
  // multi-byte: 3-byte chars count by BYTES, not characters
  assert.ok(!v.isValidAuditMetadata({ s: '\u20ac'.repeat(1400) }));
});

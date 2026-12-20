'use strict';

/**
 * Task 6 — Indicator Canonicalization tests.
 * All pure (no DB, no network).
 *
 * Covers:
 *  DOMAIN: lowercase, trailing-dot removal, rejection of scheme/path/port
 *  URL:    scheme+host lowercase, query/fragment/credentials stripped, path normalized
 *  UPI:    delegates to parser; lowercase, VPA structure preserved
 *  PATTERN: trim + lowercase, exact-match semantics
 *  Invalid types / non-strings / empty strings
 */

const test   = require('node:test');
const assert = require('node:assert/strict');
const {
  canonicalizeIndicator,
  canonicalizeDomain,
  canonicalizeUrl,
  canonicalizeUpi,
  canonicalizePattern,
} = require('../services/indicatorCanonicalizer');

// ─────────────────────────────────────────────────────────────────────────────
// DOMAIN
// ─────────────────────────────────────────────────────────────────────────────

test('DOMAIN: lowercase conversion', () => {
  const r = canonicalizeDomain('Evil.Example.COM');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'evil.example.com');
});

test('DOMAIN: trailing dot removed', () => {
  const r = canonicalizeDomain('evil.example.com.');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'evil.example.com');
});

test('DOMAIN: uppercase + trailing dot combined', () => {
  const r = canonicalizeDomain('EVIL.EXAMPLE.COM.');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'evil.example.com');
});

test('DOMAIN: already canonical passes unchanged', () => {
  const r = canonicalizeDomain('evil.example.com');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'evil.example.com');
});

test('DOMAIN: single label', () => {
  const r = canonicalizeDomain('localhost');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'localhost');
});

test('DOMAIN: rejects URL with scheme', () => {
  const r = canonicalizeDomain('http://evil.com');
  assert.ok(!r.ok);
  assert.ok(r.reason.length > 0);
});

test('DOMAIN: rejects domain with path', () => {
  const r = canonicalizeDomain('evil.com/path');
  assert.ok(!r.ok);
});

test('DOMAIN: rejects domain with port', () => {
  const r = canonicalizeDomain('evil.com:8080');
  assert.ok(!r.ok);
});

test('DOMAIN: rejects domain with @', () => {
  const r = canonicalizeDomain('user@evil.com');
  assert.ok(!r.ok);
});

test('DOMAIN: rejects domain with query', () => {
  const r = canonicalizeDomain('evil.com?q=1');
  assert.ok(!r.ok);
});

test('DOMAIN: rejects empty string', () => {
  const r = canonicalizeDomain('');
  assert.ok(!r.ok);
});

test('DOMAIN: rejects non-string', () => {
  const r = canonicalizeDomain(null);
  assert.ok(!r.ok);
});

test('DOMAIN: rejects leading dot', () => {
  const r = canonicalizeDomain('.evil.com');
  assert.ok(!r.ok);
});

test('DOMAIN: rejects whitespace-only', () => {
  const r = canonicalizeDomain('   ');
  assert.ok(!r.ok);
});

test('DOMAIN: dispatcher routes correctly', () => {
  const r = canonicalizeIndicator('DOMAIN', 'EVIL.COM.');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'evil.com');
});

// ─────────────────────────────────────────────────────────────────────────────
// URL
// ─────────────────────────────────────────────────────────────────────────────

test('URL: scheme + host lowercased', () => {
  const r = canonicalizeUrl('HTTPS://Evil.Example.COM/Path');
  assert.ok(r.ok);
  assert.ok(r.canonical.startsWith('https://evil.example.com'));
});

test('URL: query string stripped', () => {
  const r = canonicalizeUrl('https://evil.com/page?token=abc&redirect=evil');
  assert.ok(r.ok);
  assert.ok(!r.canonical.includes('?'), 'Query string must be removed');
  assert.ok(!r.canonical.includes('token'), 'Query parameters must be removed');
});

test('URL: fragment stripped', () => {
  const r = canonicalizeUrl('https://evil.com/page#section');
  assert.ok(r.ok);
  assert.ok(!r.canonical.includes('#'), 'Fragment must be removed');
});

test('URL: credentials stripped', () => {
  const r = canonicalizeUrl('https://user:pass@evil.com/path');
  assert.ok(r.ok);
  assert.ok(!r.canonical.includes('user'), 'Username must be removed');
  assert.ok(!r.canonical.includes('pass'), 'Password must be removed');
  assert.ok(!r.canonical.includes('@'), '@ must be removed');
});

test('URL: default HTTPS port (443) removed', () => {
  const r = canonicalizeUrl('https://evil.com:443/path');
  assert.ok(r.ok);
  assert.ok(!r.canonical.includes(':443'), 'Default port 443 must be removed');
});

test('URL: default HTTP port (80) removed', () => {
  const r = canonicalizeUrl('http://evil.com:80/path');
  assert.ok(r.ok);
  assert.ok(!r.canonical.includes(':80'), 'Default port 80 must be removed');
});

test('URL: non-default port retained', () => {
  const r = canonicalizeUrl('https://evil.com:8443/path');
  assert.ok(r.ok);
  assert.ok(r.canonical.includes(':8443'), 'Non-default port must be retained');
});

test('URL: path preserved', () => {
  const r = canonicalizeUrl('https://evil.com/malware/download');
  assert.ok(r.ok);
  assert.ok(r.canonical.includes('/malware/download'));
});

test('URL: trailing slash on root path normalizes correctly', () => {
  const r = canonicalizeUrl('https://evil.com/');
  assert.ok(r.ok);
  // Root path may be / or empty; must not crash
  assert.ok(r.canonical.startsWith('https://evil.com'));
});

test('URL: plain domain URL (no path)', () => {
  const r = canonicalizeUrl('https://evil.com');
  assert.ok(r.ok);
  assert.ok(r.canonical.startsWith('https://evil.com'));
});

test('URL: rejects non-http scheme', () => {
  const r = canonicalizeUrl('ftp://evil.com/file');
  assert.ok(!r.ok);
  assert.ok(r.reason.includes('http'));
});

test('URL: rejects javascript: scheme', () => {
  const r = canonicalizeUrl('javascript:alert(1)');
  assert.ok(!r.ok);
});

test('URL: rejects unparseable string', () => {
  const r = canonicalizeUrl('not a url at all !!');
  assert.ok(!r.ok);
});

test('URL: rejects empty string', () => {
  const r = canonicalizeUrl('');
  assert.ok(!r.ok);
});

test('URL: rejects non-string', () => {
  const r = canonicalizeUrl(42);
  assert.ok(!r.ok);
});

test('URL: query+fragment+credentials stripped together', () => {
  const r = canonicalizeUrl('https://admin:secret@evil.com/path?x=1&y=2#frag');
  assert.ok(r.ok);
  assert.ok(!r.canonical.includes('admin'));
  assert.ok(!r.canonical.includes('secret'));
  assert.ok(!r.canonical.includes('?'));
  assert.ok(!r.canonical.includes('#'));
  assert.ok(r.canonical.includes('/path'));
});

test('URL: dispatcher routes correctly', () => {
  const r = canonicalizeIndicator('URL', 'HTTPS://EVIL.COM/Path?q=1');
  assert.ok(r.ok);
  assert.ok(r.canonical.startsWith('https://evil.com'));
  assert.ok(!r.canonical.includes('?'));
});

// ─────────────────────────────────────────────────────────────────────────────
// UPI
// ─────────────────────────────────────────────────────────────────────────────

test('UPI: lowercased, structure preserved', () => {
  const r = canonicalizeUpi('Alice@OkAxis');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'alice@okaxis');
});

test('UPI: valid VPA passes unchanged (already lowercase)', () => {
  const r = canonicalizeUpi('user123@oksbi');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'user123@oksbi');
});

test('UPI: meaningful VPA parts preserved after canonicalization', () => {
  const r = canonicalizeUpi('John.Doe_2024@paytm');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'john.doe_2024@paytm');
  // Localpart and handle structure intact
  const [lp, h] = r.canonical.split('@');
  assert.strictEqual(lp, 'john.doe_2024');
  assert.strictEqual(h, 'paytm');
});

test('UPI: rejects invalid VPA (missing @)', () => {
  const r = canonicalizeUpi('invaliddomain');
  assert.ok(!r.ok);
  assert.ok(r.reason.length > 0);
});

test('UPI: rejects empty string', () => {
  const r = canonicalizeUpi('');
  assert.ok(!r.ok);
});

test('UPI: dispatcher routes correctly', () => {
  const r = canonicalizeIndicator('UPI', 'User@OkAxis');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'user@okaxis');
});

// ─────────────────────────────────────────────────────────────────────────────
// PATTERN
// ─────────────────────────────────────────────────────────────────────────────

test('PATTERN: trim + lowercase', () => {
  const r = canonicalizePattern('  EVIL PATTERN  ');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'evil pattern');
});

test('PATTERN: already canonical passes unchanged', () => {
  const r = canonicalizePattern('evil pattern');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'evil pattern');
});

test('PATTERN: regex-like strings preserved (not evaluated)', () => {
  const r = canonicalizePattern('/refund.*scam/i');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, '/refund.*scam/i');
});

test('PATTERN: similar-but-different patterns are NOT duplicates', () => {
  // "evil.com" and "evil com" produce different canonical values.
  const r1 = canonicalizePattern('evil.com');
  const r2 = canonicalizePattern('evil com');
  assert.ok(r1.ok && r2.ok);
  assert.notStrictEqual(r1.canonical, r2.canonical);
});

test('PATTERN: case-fold only — different spellings are exact-match duplicates', () => {
  const r1 = canonicalizePattern('EVIL PATTERN');
  const r2 = canonicalizePattern('evil pattern');
  assert.ok(r1.ok && r2.ok);
  assert.strictEqual(r1.canonical, r2.canonical);
});

test('PATTERN: rejects empty string', () => {
  const r = canonicalizePattern('');
  assert.ok(!r.ok);
});

test('PATTERN: rejects whitespace-only string', () => {
  const r = canonicalizePattern('   ');
  assert.ok(!r.ok);
});

test('PATTERN: rejects non-string', () => {
  const r = canonicalizePattern(null);
  assert.ok(!r.ok);
});

test('PATTERN: dispatcher routes correctly', () => {
  const r = canonicalizeIndicator('PATTERN', '  REFUND SCAM  ');
  assert.ok(r.ok);
  assert.strictEqual(r.canonical, 'refund scam');
});

// ─────────────────────────────────────────────────────────────────────────────
// Invalid / unknown type
// ─────────────────────────────────────────────────────────────────────────────

test('Dispatcher: unknown type returns error', () => {
  const r = canonicalizeIndicator('UNKNOWN_TYPE', 'anything');
  assert.ok(!r.ok);
  assert.ok(r.reason.includes('Unknown'));
});

test('Dispatcher: null type returns error', () => {
  const r = canonicalizeIndicator(null, 'anything');
  assert.ok(!r.ok);
});

// ── Audit regression: IDN domains + empty labels ─────────────────────────────
test('canonicalizeDomain: Unicode IDN is converted to punycode (matches URL-host form)', () => {
  const { canonicalizeDomain, canonicalizeUrl } = require('../services/indicatorCanonicalizer');
  const d = canonicalizeDomain('Bücher.DE');
  assert.equal(d.ok, true);
  assert.equal(d.canonical, 'xn--bcher-kva.de');
  const u = new URL(canonicalizeUrl('https://bücher.de/x').canonical);
  assert.equal(u.hostname, d.canonical);
});

test('canonicalizeDomain: empty label and invalid IDNA rejected', () => {
  const { canonicalizeDomain } = require('../services/indicatorCanonicalizer');
  assert.equal(canonicalizeDomain('a..com').ok, false);
  assert.equal(canonicalizeDomain('exa mple.com').ok, false);
});

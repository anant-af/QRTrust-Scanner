'use strict';

/**
 * Task 5 — Text analysis tests.
 *
 * All pure (no DB, no network). Covers:
 *  - Valid payloads (plain text, vCard, contact, etc.)
 *  - Size boundary enforcement (byte-level)
 *  - Safe normalization (NUL removal, CRLF → LF, content preserved)
 *  - Suspicious pattern detection (script, encoded, social engineering, PII)
 *  - Evidence structure integrity
 *  - Edge cases: empty, non-string, control chars, binary
 */

const test   = require('node:test');
const assert = require('node:assert/strict');
const { analyzeText } = require('../services/textAnalysis');

// ── helpers ────────────────────────────────────────────────────────────────────

const VALID_TYPES    = new Set(['THREAT_INDICATOR','URL_SECURITY','REDIRECT','UPI_VALIDATION','PAYLOAD_VALIDATION']);
const VALID_SOURCES  = new Set(['INTERNAL_THREAT_DB','URL_INSPECTOR','REDIRECT_INSPECTOR','UPI_PARSER','PAYLOAD_VALIDATOR']);
const VALID_SEVS     = new Set(['INFO','LOW','MEDIUM','HIGH','CRITICAL']);
const MAX_BYTES      = 8192; // LIMITS.SCAN_PAYLOAD_BYTES

function assertEvidenceShape(ev, label) {
  assert.ok(VALID_TYPES.has(ev.type),     `${label}: bad evidence type "${ev.type}"`);
  assert.ok(VALID_SOURCES.has(ev.source), `${label}: bad source "${ev.source}"`);
  assert.ok(VALID_SEVS.has(ev.severity),  `${label}: bad severity "${ev.severity}"`);
  assert.ok(typeof ev.finding === 'string' && ev.finding.length > 0, `${label}: finding must be non-empty string`);
  assert.ok(ev.finding.length <= 500,  `${label}: finding exceeds 500 chars`);
  if (ev.details != null) {
    assert.strictEqual(typeof ev.details, 'string', `${label}: details must be string`);
    assert.ok(ev.details.length <= 2048, `${label}: details exceeds 2048 chars`);
  }
  assert.ok('indicatorId' in ev, `${label}: indicatorId must be present`);
  assert.strictEqual(ev.indicatorId, null, `${label}: indicatorId must be null (TEXT has no indicator lookup)`);
}

function assertClean(r, label = '') {
  assert.ok(r.valid, `${label} should be valid`);
  assert.ok(r.normalized != null, `${label} normalized must not be null`);
  assert.strictEqual(r.invalidReason, null, `${label} invalidReason must be null`);
  assert.ok(Array.isArray(r.evidence), `${label} evidence must be array`);
  r.evidence.forEach((ev, i) => assertEvidenceShape(ev, `${label}[${i}]`));
}

// ── Valid payloads ─────────────────────────────────────────────────────────────

test('TEXT: simple plain text is valid', () => {
  const r = analyzeText('Hello World');
  assertClean(r, 'plain-text');
  assert.strictEqual(r.normalized, 'Hello World');
});

test('TEXT: clean payload emits INFO evidence', () => {
  const r = analyzeText('Simple clean QR text payload');
  assert.ok(r.valid);
  assert.ok(r.evidence.length >= 1);
  const info = r.evidence.find(e => e.severity === 'INFO' && e.finding.includes('passed'));
  assert.ok(info, 'Clean payload should produce INFO evidence');
});

test('TEXT: vCard-style content is valid', () => {
  const vcard = [
    'BEGIN:VCARD',
    'VERSION:3.0',
    'FN:Jane Doe',
    'TEL:+919876543210',
    'END:VCARD',
  ].join('\n');
  const r = analyzeText(vcard);
  assert.ok(r.valid);
  assert.strictEqual(r.normalized, vcard);
});

test('TEXT: multiline text preserves line content', () => {
  const input = 'Line one\nLine two\nLine three';
  const r = analyzeText(input);
  assert.ok(r.valid);
  assert.strictEqual(r.normalized, input);
});

test('TEXT: Unicode content is valid and preserved', () => {
  const input = 'नमस्ते दुनिया — QR कोड'; // Hindi
  const r = analyzeText(input);
  assert.ok(r.valid);
  assert.strictEqual(r.normalized, input);
});

// ── Non-string / empty inputs ──────────────────────────────────────────────────

test('TEXT: non-string inputs rejected', () => {
  for (const bad of [null, undefined, 42, {}, []]) {
    const r = analyzeText(bad);
    assert.strictEqual(r.valid, false, `Should reject ${JSON.stringify(bad)}`);
    assert.strictEqual(r.normalized, null);
    assert.ok(typeof r.invalidReason === 'string' && r.invalidReason.length > 0);
  }
});

test('TEXT: empty string rejected', () => {
  const r = analyzeText('');
  assert.strictEqual(r.valid, false);
  assert.ok(r.invalidReason.length > 0);
});

// ── Size boundary enforcement ──────────────────────────────────────────────────

test('TEXT: payload exactly at byte limit is accepted', () => {
  // All ASCII so 1 byte/char; construct exactly 8192-byte string.
  const payload = 'A'.repeat(MAX_BYTES);
  assert.strictEqual(Buffer.byteLength(payload, 'utf8'), MAX_BYTES);
  const r = analyzeText(payload);
  assert.ok(r.valid, 'Payload at exact byte limit should be valid');
});

test('TEXT: payload one byte over limit is rejected', () => {
  const payload = 'A'.repeat(MAX_BYTES + 1);
  const r = analyzeText(payload);
  assert.strictEqual(r.valid, false);
  assert.ok(r.invalidReason.includes('8192') || r.invalidReason.includes('limit'));
  const ev = r.evidence.find(e => e.finding.includes('size limit') || e.finding.includes('limit'));
  assert.ok(ev, 'Should produce evidence for oversized payload');
  assertEvidenceShape(ev, 'oversized');
  assert.strictEqual(ev.severity, 'HIGH');
});

test('TEXT: multibyte UTF-8 payload byte-counted correctly', () => {
  // '€' = 3 bytes in UTF-8. Fill to just under the limit.
  const euro = '€';
  assert.strictEqual(Buffer.byteLength(euro, 'utf8'), 3);
  // 8190 bytes = 2730 '€' chars (2730 × 3 = 8190 bytes < 8192)
  const payload = euro.repeat(2730);
  assert.ok(Buffer.byteLength(payload, 'utf8') <= MAX_BYTES);
  const r = analyzeText(payload);
  assert.ok(r.valid);
});

test('TEXT: multibyte UTF-8 over limit is rejected', () => {
  // 2731 × 3 = 8193 bytes > 8192
  const payload = '€'.repeat(2731);
  assert.ok(Buffer.byteLength(payload, 'utf8') > MAX_BYTES);
  const r = analyzeText(payload);
  assert.strictEqual(r.valid, false);
});

// ── Safe normalization ─────────────────────────────────────────────────────────

test('TEXT: CRLF is normalized to LF', () => {
  const r = analyzeText('line1\r\nline2\r\nline3');
  assert.ok(r.valid);
  assert.strictEqual(r.normalized, 'line1\nline2\nline3');
});

test('TEXT: bare CR is normalized to LF', () => {
  const r = analyzeText('line1\rline2');
  assert.ok(r.valid);
  assert.strictEqual(r.normalized, 'line1\nline2');
});

test('TEXT: NUL bytes are stripped and flagged', () => {
  const input = 'hello\x00world';
  const r = analyzeText(input);
  assert.ok(r.valid);
  assert.strictEqual(r.normalized, 'helloworld', 'NUL should be removed');
  const ev = r.evidence.find(e => e.finding.includes('NUL'));
  assert.ok(ev, 'Should flag NUL byte');
  assert.strictEqual(ev.severity, 'HIGH');
  assertEvidenceShape(ev, 'nul-byte');
});

test('TEXT: content characters preserved during normalization', () => {
  // Normalization must not alter text characters — only control chars.
  const input = 'Prices: \$100 & \$200, discount: 50%\nContact: +91-9876543210';
  const r = analyzeText(input);
  assert.ok(r.valid);
  assert.strictEqual(r.normalized, input); // dollar signs, &, % must survive
});

test('TEXT: tabs and newlines preserved (not stripped)', () => {
  const input = 'col1\tcol2\tcol3\nrow2a\trow2b';
  const r = analyzeText(input);
  assert.ok(r.valid);
  assert.strictEqual(r.normalized, input);
});

// ── Control character detection ────────────────────────────────────────────────

test('TEXT: non-printable control chars detected and flagged', () => {
  const input = 'hello\x01world'; // SOH control character
  const r = analyzeText(input);
  assert.ok(r.valid); // still valid — we flag but don't reject
  const ev = r.evidence.find(e => e.finding.includes('control'));
  assert.ok(ev, 'Should flag non-printable control char');
  assert.strictEqual(ev.severity, 'MEDIUM');
  assertEvidenceShape(ev, 'ctrl-char');
});

test('TEXT: BEL character detected as control char', () => {
  const r = analyzeText('ring\x07bell');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('control'));
  assert.ok(ev);
});

test('TEXT: DEL character detected as control char', () => {
  const r = analyzeText('del\x7fchar');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('control'));
  assert.ok(ev);
});

// ── Script / injection patterns ────────────────────────────────────────────────

test('TEXT: <script> tag produces CRITICAL evidence', () => {
  const r = analyzeText('<script>alert("xss")</script>');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.severity === 'CRITICAL' && e.finding.includes('Script'));
  assert.ok(ev, 'Should detect <script> tag');
  assertEvidenceShape(ev, 'script-tag');
});

test('TEXT: javascript: URI produces CRITICAL evidence', () => {
  const r = analyzeText('Click: javascript:alert(1)');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.severity === 'CRITICAL' && e.finding.includes('javascript'));
  assert.ok(ev);
  assertEvidenceShape(ev, 'js-uri');
});

test('TEXT: vbscript: URI produces CRITICAL evidence', () => {
  const r = analyzeText('vbscript:MsgBox("test")');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.severity === 'CRITICAL' && e.finding.includes('vbscript'));
  assert.ok(ev);
});

test('TEXT: data: URI produces HIGH evidence', () => {
  const r = analyzeText('data:text/html,<h1>test</h1>');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('data:'));
  assert.ok(ev);
  assert.strictEqual(ev.severity, 'HIGH');
});

test('TEXT: javascript: case-insensitive detection', () => {
  const r = analyzeText('JAVASCRIPT:void(0)');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('javascript'));
  assert.ok(ev, 'Should detect case-insensitive javascript:');
});

// ── Encoded payload detection ──────────────────────────────────────────────────

test('TEXT: long base64 block produces MEDIUM evidence', () => {
  const b64 = Buffer.from('Hello World'.repeat(10)).toString('base64'); // > 60 chars
  assert.ok(b64.length >= 60);
  const r = analyzeText(`data: ${b64}`);
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('base64'));
  assert.ok(ev, 'Should detect long base64 block');
  assert.strictEqual(ev.severity, 'MEDIUM');
});

test('TEXT: dense percent-encoding produces MEDIUM evidence', () => {
  const r = analyzeText('%3C%73%63%72%69%70%74%3E'); // <script> percent-encoded
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('percent'));
  assert.ok(ev);
  assert.strictEqual(ev.severity, 'MEDIUM');
});

test('TEXT: short percent-encoding (1-2 sequences) not flagged', () => {
  const r = analyzeText('Hello%20World%21'); // only 2 sequences — not dense enough
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('percent'));
  assert.ok(!ev, 'Should not flag short percent-encoding');
});

// ── Social engineering patterns ────────────────────────────────────────────────

test('TEXT: financial lure language produces HIGH evidence', () => {
  const r = analyzeText('Congratulations! You are a lucky winner. Claim your cashback now!');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('lure'));
  assert.ok(ev);
  assert.strictEqual(ev.severity, 'HIGH');
  assertEvidenceShape(ev, 'financial-lure');
});

test('TEXT: urgency language produces MEDIUM evidence', () => {
  const r = analyzeText('Act now! Limited time offer. Deadline today!');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('Urgency'));
  assert.ok(ev);
  assert.strictEqual(ev.severity, 'MEDIUM');
});

test('TEXT: credential harvesting language produces HIGH evidence', () => {
  const r = analyzeText('Please enter your OTP to verify your account identity');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('Credential'));
  assert.ok(ev);
  assert.strictEqual(ev.severity, 'HIGH');
});

// ── PII exposure patterns ──────────────────────────────────────────────────────

test('TEXT: Aadhaar pattern produces HIGH evidence', () => {
  const r = analyzeText('Aadhaar: 1234 5678 9012');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('Aadhaar'));
  assert.ok(ev);
  assert.strictEqual(ev.severity, 'HIGH');
});

test('TEXT: PAN card pattern produces HIGH evidence', () => {
  const r = analyzeText('PAN: ABCDE1234F');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('PAN'));
  assert.ok(ev);
  assert.strictEqual(ev.severity, 'HIGH');
});

// ── Embedded URL / UPI hints ───────────────────────────────────────────────────

test('TEXT: embedded HTTP URL produces LOW evidence', () => {
  const r = analyzeText('Visit our site: https://example.com/offer');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('URL'));
  assert.ok(ev);
  assert.strictEqual(ev.severity, 'LOW');
});

test('TEXT: embedded UPI VPA-like pattern produces INFO evidence', () => {
  const r = analyzeText('Send to: someone@okaxis for payment');
  assert.ok(r.valid);
  const ev = r.evidence.find(e => e.finding.includes('UPI'));
  assert.ok(ev);
  assert.strictEqual(ev.severity, 'INFO');
});

// ── Evidence count and structure ───────────────────────────────────────────────

test('TEXT: evidence array never exceeds 20 items', () => {
  // Craft a payload that triggers many patterns simultaneously.
  const payload = [
    '<script>',
    'javascript:void',
    'data:text/html',
    'vbscript:x',
    Buffer.from('x'.repeat(50)).toString('base64'),
    '%3C%73%63%72%69%70%74%3E%3C%73%63%72%69%70%74%3E',
    'You are a winner! Claim your cashback!',
    'Act now! Limited time! Deadline today!',
    'Enter your OTP to verify your account',
    'Visit: https://evil.example.com/phishing-page-long',
    'pay@upi',
    '1234 5678 9012',
    'ABCDE1234F',
    '\x01\x02',
  ].join(' ');
  const r = analyzeText(payload);
  assert.ok(r.valid);
  assert.ok(r.evidence.length <= 20, `Evidence count ${r.evidence.length} must be <= 20`);
  r.evidence.forEach((ev, i) => assertEvidenceShape(ev, `multi-evidence[${i}]`));
});

test('TEXT: all evidence items from a suspicious payload have valid structure', () => {
  const r = analyzeText('Click javascript:alert(1) to win prize! Enter PIN here.');
  assert.ok(r.valid);
  assert.ok(r.evidence.length > 0);
  r.evidence.forEach((ev, i) => assertEvidenceShape(ev, `structured[${i}]`));
});

test('TEXT: evidence source is always PAYLOAD_VALIDATOR for text analysis', () => {
  const r = analyzeText('<script>evil</script> cashback winner enter OTP');
  assert.ok(r.valid);
  for (const ev of r.evidence) {
    assert.strictEqual(ev.source, 'PAYLOAD_VALIDATOR', 'TEXT evidence source must be PAYLOAD_VALIDATOR');
  }
});

test('TEXT: evidence type is always PAYLOAD_VALIDATION for text analysis', () => {
  const r = analyzeText('<script>evil</script>');
  assert.ok(r.valid);
  for (const ev of r.evidence) {
    assert.strictEqual(ev.type, 'PAYLOAD_VALIDATION', 'TEXT evidence type must be PAYLOAD_VALIDATION');
  }
});

// ── No client-provided evidence/labels ────────────────────────────────────────

test('TEXT: result never includes client-controllable risk labels', () => {
  const r = analyzeText('Some payload text');
  assert.ok(r.valid);
  // The result must not expose riskLevel or riskScore — those are risk-engine concerns.
  assert.ok(!('riskLevel' in r), 'analyzeText must not set riskLevel');
  assert.ok(!('riskScore' in r), 'analyzeText must not set riskScore');
  // Evidence items must not have client-settable fields beyond the defined schema.
  for (const ev of r.evidence) {
    assert.ok(!('riskLevel' in ev), 'evidence must not have riskLevel');
    assert.ok(!('riskScore' in ev), 'evidence must not have riskScore');
  }
});

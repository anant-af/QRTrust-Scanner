'use strict';

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { parseUpiUri, parseUpi } = require('../services/upiService');
const { classifyPayload } = require('../services/payloadClassifier');

const sev = (r) => r.evidence.map((e) => e.severity);

test('UPI URI: normal approved format', () => {
  const r = parseUpiUri('upi://pay?pa=merchant@okaxis&pn=Merchant&am=100&cu=INR');
  assert.equal(r.valid, true);
  assert.equal(r.canonical, 'merchant@okaxis');
  assert.equal(r.action, 'pay');
  assert.equal(r.amount, 100);
  assert.equal(r.currency, 'INR');
  assert.deepEqual(r.evidence.filter((e) => ['HIGH', 'CRITICAL', 'MEDIUM'].includes(e.severity)), []);
});

test('UPI URI: scheme/action/param-name case and VPA case are normalised', () => {
  const r = parseUpiUri('UPI://PAY?PA=Shop.Name@OkAxis&PN=x&AM=10.50&CU=inr');
  assert.equal(r.valid, true);
  assert.equal(r.canonical, 'shop.name@okaxis');
  assert.equal(r.amount, 10.5);
  assert.equal(r.currency, 'INR');
});

test('UPI URI: percent-encoded values (VPA @, UTF-8 names, spaces) are decoded', () => {
  const r = parseUpiUri('upi://pay?pa=a%40okaxis&pn=Caf%C3%A9%20Coffee%20Day&tn=Order%20%23123');
  assert.equal(r.valid, true);
  assert.equal(r.canonical, 'a@okaxis');
});

test('UPI URI: surrounding whitespace is trimmed; raw spaces inside names are tolerated', () => {
  assert.equal(parseUpiUri('  upi://pay?pa=a@okaxis&pn=Cafe Coffee Day \n').valid, true);
});

test('UPI URI: missing pa / empty pa / no params → invalid', () => {
  for (const u of ['upi://pay?pn=OnlyName', 'upi://pay?pa=&pn=x', 'upi://pay?pa=%20&pn=x', 'upi://pay', 'upi://pay?', 'upi://pay?&&']) {
    const r = parseUpiUri(u);
    assert.equal(r.valid, false, u);
    assert.equal(r.canonical, null);
    assert.ok(r.evidence.length > 0);
  }
});

test('UPI URI: malformed structure → invalid', () => {
  for (const u of ['upi:pay?pa=a@b', 'upi://', 'upi:///pay?pa=a@b', 'http://x', 'upi://pay?pa=a@b%ZZ', 'upi://pay?pa=a@b%', 'upi://pay?pa=a%00@b', 'upi://pay?pa=a@b&pn=%0d%0a', 'upi://pay?%00=1&pa=a@b', 'upi://pay?p a=1&pa=a@b', '', '   ', 'upi://pay?pa=nota vpa']) {
    assert.equal(parseUpiUri(u).valid, false, JSON.stringify(u));
  }
  assert.equal(parseUpiUri(null).valid, false);
  assert.equal(parseUpiUri(42).valid, false);
  assert.equal(parseUpiUri({}).valid, false);
});

test('UPI URI: unsupported actions are INVALID (collect requests are not analysed as payments)', () => {
  for (const a of ['collect', 'mandate', 'PAYX', '']) {
    const r = parseUpiUri(`upi://${a}?pa=a@okaxis`);
    assert.equal(r.valid, false, a);
  }
});

test('UPI URI: duplicate parameters are rejected (ambiguous payee/amount)', () => {
  assert.equal(parseUpiUri('upi://pay?pa=a@okaxis&pa=b@okaxis').valid, false);
  assert.equal(parseUpiUri('upi://pay?pa=a@okaxis&am=1&AM=2').valid, false);
  assert.equal(parseUpiUri('upi://pay?pa=a@okaxis&zzz=1&zzz=2').valid, false);
});

test('UPI URI: amount edge cases', () => {
  const ok = (am) => parseUpiUri(`upi://pay?pa=a@okaxis&am=${am}`);
  for (const bad of ['-5', '1e9', '1,000', 'NaN', 'Infinity', '0x10', '100.123', '.5', '5.', 'abc', '1000000000', '1 0', '%2B5', '1e2']) {
    assert.equal(ok(bad).valid, false, `am=${bad}`);
  }
  assert.equal(ok('0').valid, true); assert.ok(sev(ok('0')).includes('LOW'));
  assert.equal(ok('0.01').valid, true);
  assert.equal(ok('1').amount, 1);
  assert.equal(ok('99999.99').valid, true);
  assert.deepEqual(sev(ok('99999.99')).filter((s) => s === 'MEDIUM'), []);
  assert.equal(ok('100000').valid, true);
  assert.deepEqual(sev(ok('100000')).filter((s) => s === 'MEDIUM'), [], 'exactly the limit is fine');
  assert.ok(sev(ok('100000.01')).includes('MEDIUM'), 'above the per-transaction limit');
  assert.ok(sev(ok('999999999.99')).includes('MEDIUM'));
});

test('UPI URI: currency other than INR is flagged (MEDIUM), INR in any case is fine', () => {
  assert.ok(sev(parseUpiUri('upi://pay?pa=a@okaxis&cu=USD')).includes('MEDIUM'));
  assert.deepEqual(sev(parseUpiUri('upi://pay?pa=a@okaxis&cu=inr')).filter((s) => s === 'MEDIUM'), []);
});

test('UPI URI: unexpected parameters are INFO only (names listed, values never)', () => {
  const r = parseUpiUri('upi://pay?pa=a@okaxis&foo=SECRETVALUE&bar=2');
  assert.equal(r.valid, true);
  const e = r.evidence.find((x) => /unexpected parameter/.test(x.finding));
  assert.equal(e.severity, 'INFO');
  assert.match(e.details, /foo/);
  assert.ok(!JSON.stringify(r.evidence).includes('SECRETVALUE'));
});

test('UPI URI: too many parameters → invalid', () => {
  const q = Array.from({ length: 30 }, (_, i) => `p${i}=1`).join('&');
  assert.equal(parseUpiUri(`upi://pay?pa=a@okaxis&${q}`).valid, false);
});

test('UPI URI: malicious / deceptive values', () => {
  const name = parseUpiUri('upi://pay?pa=a@okaxis&pn=refund@paytm');
  assert.ok(sev(name).includes('HIGH'), 'payee name that looks like an address');
  assert.ok(sev(parseUpiUri('upi://pay?pa=a@okaxis&pn=visit%20https://evil.test')).includes('HIGH'));
  assert.ok(sev(parseUpiUri(`upi://pay?pa=a@okaxis&pn=${'x'.repeat(150)}`)).includes('MEDIUM'));
  assert.ok(sev(parseUpiUri('upi://pay?pa=a@okaxis&url=https://evil.test/x')).includes('MEDIUM'));
  // VPA-level checks are unchanged (suspicious localpart pattern still HIGH)
  assert.ok(sev(parseUpiUri('upi://pay?pa=refund12345@okaxis')).includes('HIGH'));
  // injection-ish content never changes the payee
  const inj = parseUpiUri('upi://pay?pa=a@okaxis&pn=x%26pa%3Devil@okaxis');
  assert.equal(inj.canonical, 'a@okaxis');
});

test('UPI URI: VPA validation is NOT weakened (same result as parseUpi)', () => {
  for (const vpa of ['a@b', 'ab@okaxis', 'a b@okaxis', '@okaxis', 'a@', 'a@@b', 'A@OKAXIS', 'x'.repeat(100) + '@okaxis', 'a@ok_axis']) {
    const direct = parseUpi(vpa);
    const viaUri = parseUpiUri(`upi://pay?pa=${encodeURIComponent(vpa)}`);
    assert.equal(viaUri.valid, direct.valid, vpa);
    assert.equal(viaUri.canonical, direct.canonical, vpa);
  }
});

test('UPI URI: fragment ignored with INFO; oversize rejected', () => {
  const r = parseUpiUri('upi://pay?pa=a@okaxis#frag');
  assert.equal(r.valid, true);
  assert.ok(r.evidence.some((e) => /fragment/.test(e.finding)));
  assert.equal(parseUpiUri(`upi://pay?pa=a@okaxis&pn=${'x'.repeat(9000)}`).valid, false);
});

test('UPI URI: result never exposes raw parameter values other than the canonical VPA', () => {
  const r = parseUpiUri('upi://pay?pa=a@okaxis&pn=PRIVATENAME&tn=PRIVATENOTE&tr=REF99');
  const dump = JSON.stringify(r);
  for (const v of ['PRIVATENAME', 'PRIVATENOTE', 'REF99']) assert.ok(!dump.includes(v), v);
});

// ── classifier ───────────────────────────────────────────────────────────────

test('classifier: URL / UPI / TEXT', () => {
  const t = (s) => classifyPayload(s);
  assert.equal(t('https://example.com').payloadType, 'URL');
  assert.equal(t('http://example.com/a?b=1').payloadType, 'URL');
  assert.equal(t('HTTPS://EXAMPLE.COM').payloadType, 'URL');
  assert.equal(t('  https://example.com  ').payloadType, 'URL');
  assert.equal(t('upi://pay?pa=a@b').payloadType, 'UPI');
  assert.equal(t('UPI://PAY?pa=a@b').payloadType, 'UPI');
  for (const x of ['hello', 'javascript:alert(1)', 'ftp://x/y', 'tel:+911234567890', 'WIFI:S:x;T:WPA;P:y;;', 'mailto:a@b.com', 'a@okaxis', 'upi:pay?pa=a@b', 'httpx://a', 'xhttp://a', 'http:/a', 'see https://a.com for info', 'upi //x']) {
    assert.equal(t(x).payloadType, 'TEXT', x);
  }
});

test('classifier: input validation', () => {
  for (const bad of [undefined, null, 1, true, {}, [], '', ' ', '\n\t']) {
    const r = classifyPayload(bad);
    assert.equal(r.ok, false);
    assert.equal(r.code, 'PAYLOAD_REQUIRED');
  }
  assert.equal(classifyPayload('a'.repeat(8192)).ok, true);
  const big = classifyPayload('a'.repeat(8193));
  assert.equal(big.ok, false);
  assert.equal(big.code, 'PAYLOAD_TOO_LARGE');
  assert.equal(classifyPayload('é'.repeat(4097)).code, 'PAYLOAD_TOO_LARGE', 'limit is in BYTES, not characters');
});

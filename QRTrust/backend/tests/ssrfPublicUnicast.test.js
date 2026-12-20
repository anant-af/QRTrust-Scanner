'use strict';

/**
 * Audit regression: classifyIp must enforce PUBLIC-UNICAST validation, not only
 * a denylist of the most common ranges. These addresses were previously
 * classified SAFE although they are non-global or can embed loopback/private IPv4.
 */

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { classifyIp, checkSsrf } = require('../services/ssrfDetector');

const MUST_BLOCK = [
  ['64:ff9b::7f00:1', 'NAT64 embedding 127.0.0.1'],
  ['64:ff9b::a00:1', 'NAT64 embedding 10.0.0.1'],
  ['::7f00:1', 'IPv4-compatible 127.0.0.1'],
  ['2002:7f00:1::', '6to4 embedding 127.0.0.1'],
  ['2002:c0a8:101::1', '6to4 embedding 192.168.1.1'],
  ['2001::1', 'Teredo'],
  ['2001:db8::1', 'IPv6 documentation'],
  ['fec0::1', 'deprecated site-local'],
  ['100::1', 'IPv6 discard prefix'],
  ['192.88.99.1', 'deprecated 6to4 relay anycast'],
  ['192.0.0.9', 'IETF protocol assignments'],
];

for (const [ip, label] of MUST_BLOCK) {
  test(`SSRF public-unicast: ${ip} (${label}) is blocked`, () => {
    const r = classifyIp(ip);
    assert.equal(r.safe, false);
    assert.notEqual(r.result, 'SAFE');
  });
}

const MUST_ALLOW = ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700:4700::1111', '2a00:1450:4001:81b::200e'];
for (const ip of MUST_ALLOW) {
  test(`SSRF public-unicast: public address ${ip} stays SAFE`, () => {
    assert.deepEqual(classifyIp(ip), { safe: true, result: 'SAFE' });
  });
}

test('SSRF: previously covered ranges keep their specific result codes', () => {
  assert.equal(classifyIp('127.0.0.1').result, 'LOOPBACK');
  assert.equal(classifyIp('::1').result, 'LOOPBACK');
  assert.equal(classifyIp('10.1.2.3').result, 'PRIVATE');
  assert.equal(classifyIp('fc00::1').result, 'PRIVATE');
  assert.equal(classifyIp('169.254.169.254').result, 'LINK_LOCAL');
  assert.equal(classifyIp('fe80::1').result, 'LINK_LOCAL');
  assert.equal(classifyIp('::').result, 'UNSPECIFIED');
  assert.equal(classifyIp('::ffff:127.0.0.1').result, 'LOOPBACK');
  assert.equal(classifyIp('ff02::1').result, 'MULTICAST');
});

test('SSRF: literal-IP URL hosts go through the same public-unicast check', () => {
  assert.equal(checkSsrf('http://[64:ff9b::7f00:1]/', null).safe, false);
  assert.equal(checkSsrf('http://[2002:7f00:1::]/', null).safe, false);
  assert.equal(checkSsrf('https://8.8.8.8/', null).safe, true);
});

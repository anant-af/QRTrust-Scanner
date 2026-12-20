import assert from "node:assert/strict";
import test from "node:test";
import { assertSafeDestination, isPublicIp, SsrfBlockedError } from "../src/services/network/ssrfGuard.js";

const policy = { allowedPorts: new Set([80, 443]), allowPrivateAddresses: false };

test("blocks loopback, private, link-local/metadata, CGNAT, multicast and reserved addresses", () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254",
    "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fc00::1", "fd12::1",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "2002:7f00:1::1"]) {
    assert.equal(isPublicIp(ip), false, ip);
  }
});

test("allows ordinary public addresses; rejects non-IPs", () => {
  for (const ip of ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"]) assert.equal(isPublicIp(ip), true, ip);
  for (const nope of ["localhost", "example.com", "", "999.1.1.1"]) assert.equal(isPublicIp(nope), false, nope);
});

test("pre-flight rejects IP literals in every spelling the URL parser canonicalises", () => {
  for (const url of ["http://127.0.0.1/", "http://2130706433/", "http://0x7f.1/", "http://[::1]/",
    "http://[::ffff:127.0.0.1]/", "http://169.254.169.254/latest/meta-data/"]) {
    assert.throws(() => assertSafeDestination(new URL(url), policy), SsrfBlockedError, url);
  }
});

test("pre-flight enforces scheme, port allow-list and no embedded credentials", () => {
  assert.throws(() => assertSafeDestination(new URL("ftp://example.com/"), policy), SsrfBlockedError);
  assert.throws(() => assertSafeDestination(new URL("http://example.com:6379/"), policy), /Port 6379/);
  assert.throws(() => assertSafeDestination(new URL("http://user:pw@example.com/"), policy), /credentials/);
  assert.doesNotThrow(() => assertSafeDestination(new URL("https://example.com/"), policy));
  assert.doesNotThrow(() => assertSafeDestination(new URL("http://example.com:80/"), policy));
});

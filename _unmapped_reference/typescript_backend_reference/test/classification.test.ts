import assert from "node:assert/strict";
import test from "node:test";
import { classifyRawPayload, normalizePayload } from "../src/services/input/payloadNormalizer.js";

test("classifies HTTP URL, UPI and text", () => {
  assert.equal(classifyRawPayload("https://example.com"), "URL");
  assert.equal(classifyRawPayload("upi://pay?pa=test@upi"), "UPI");
  assert.equal(classifyRawPayload("UPI:foo"), "UPI");
  assert.equal(classifyRawPayload("Hello from QRTrust"), "TEXT");
});

test("normalizes a URL", () => {
  const result = normalizePayload("https://example.com/a", "DECODED_PAYLOAD");
  assert.ok(result.valid);
  assert.equal(result.payload.type, "URL");
});

test("normalizes the UPI scheme prefix to lower case", () => {
  const result = normalizePayload("UPI://PAY?pa=a@b", "DECODED_PAYLOAD");
  assert.ok(result.valid);
  assert.equal(result.payload.normalized, "upi://pay?pa=a@b");
});

test("REGRESSION: malformed URL and blank payload are INVALID_PAYLOAD, not a crash", () => {
  for (const bad of ["http://", "https://exa mple.com", "   ", ""]) {
    const result = normalizePayload(bad, "DECODED_PAYLOAD");
    assert.equal(result.valid, false, bad);
    assert.ok(!result.valid && result.status === "INVALID_PAYLOAD");
  }
});

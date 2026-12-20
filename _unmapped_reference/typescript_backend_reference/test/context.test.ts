import assert from "node:assert/strict";
import test from "node:test";
import { verifyContext } from "../src/services/context/contextVerificationService.js";
import type { CanonicalPayload, ParsedUpi } from "../src/types/domain.js";

const upiPayload: CanonicalPayload = {
  type: "UPI", raw: "upi://pay?pa=abc@upi", normalized: "upi://pay?pa=abc@upi", source: "DECODED_PAYLOAD"
};
const upiDetails = (partial: Partial<ParsedUpi>) => ({
  kind: "UPI" as const,
  canonical: null,
  parsed: { vpa: null, payeeName: null, amount: null, currency: null, transactionReference: null,
    transactionNote: null, categoryCode: null, rawParameters: {}, ...partial }
});

test("UPI merchant context can match payee name", () => {
  const result = verifyContext({ contextType: "MERCHANT_PAYMENT", claimedName: "ABC Cafe" }, upiPayload,
    upiDetails({ payeeName: "ABC Cafe", vpa: "abc@upi" }));
  assert.equal(result.verification, "MATCH");
  assert.equal(result.evidence[0]?.status, "CONFIRMED");
});

test("UPI payee that differs from the claimed name is a HIGH mismatch", () => {
  const result = verifyContext({ contextType: "MERCHANT_PAYMENT", claimedName: "ABC Cafe" }, upiPayload,
    upiDetails({ payeeName: "Totally Different" }));
  assert.equal(result.verification, "MISMATCH");
  assert.equal(result.evidence[0]?.severity, "HIGH");
});

test("no context means NOT_PERFORMED with no evidence", () => {
  const result = verifyContext(undefined, upiPayload, upiDetails({}));
  assert.deepEqual(result, { provided: false, verification: "NOT_PERFORMED", evidence: [] });
});

test("URL context matches on hostname token; otherwise inconclusive", () => {
  const payload: CanonicalPayload = { type: "URL", raw: "", normalized: "", source: "DECODED_PAYLOAD" };
  const details = (hostname: string) => ({ kind: "URL" as const, redirect: null,
    url: { href: "", protocol: "https:", hostname, port: null, pathname: "/", search: "", hashPresent: false } });
  const ctx = { contextType: "GENERAL" as const, claimedName: "Example Bank" };
  assert.equal(verifyContext(ctx, payload, details("login.example.com")).verification, "MATCH");
  assert.equal(verifyContext(ctx, payload, details("other.org")).verification, "INCONCLUSIVE");
});

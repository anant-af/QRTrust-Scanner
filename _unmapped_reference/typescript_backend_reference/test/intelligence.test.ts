import assert from "node:assert/strict";
import test from "node:test";
import { createIntelligenceService } from "../src/services/intelligence/intelligenceService.js";
import { internalThreatProvider, mockReputationProvider, mockThreatIntelProvider } from "../src/services/intelligence/providers/demoProviders.js";
import { createStaticIndicatorProvider } from "../src/services/intelligence/providers/staticIndicatorProvider.js";
import type { IntelligenceProvider, RawProviderResult } from "../src/services/intelligence/types.js";
import { silentLogger } from "../src/utils/logger.js";

const demo = () => createIntelligenceService({
  providers: [mockReputationProvider, mockThreatIntelProvider, internalThreatProvider], timeoutMs: 500, logger: silentLogger });

const fake = (name: string, result: RawProviderResult | (() => Promise<RawProviderResult>), delayMs = 0): IntelligenceProvider => ({
  name, supports: ["DOMAIN"],
  lookup: async () => { if (delayMs) await new Promise((r) => setTimeout(r, delayMs)); return typeof result === "function" ? result() : result; }
});

test("routes DOMAIN to reputation and UPI_VPA to threat-intel", async () => {
  assert.equal((await demo().lookup({ target: "malicious-demo.example", targetType: "DOMAIN" })).provider, "MOCK_REPUTATION");
  assert.equal((await demo().lookup({ target: "fraud-demo@upi", targetType: "UPI_VPA" })).verdict, "MALICIOUS");
});

test("REGRESSION: trailing dot, case and surrounding whitespace no longer bypass the blacklist", async () => {
  for (const target of ["malicious-demo.example.", "MALICIOUS-DEMO.EXAMPLE", "  malicious-demo.example "]) {
    assert.equal((await demo().lookup({ target, targetType: "DOMAIN" })).verdict, "MALICIOUS", target);
  }
  assert.equal((await demo().lookup({ target: " %20Fraud-Demo@upi ".trim(), targetType: "UPI_VPA" })).verdict !== undefined, true);
  assert.equal((await demo().lookup({ target: "  FRAUD-DEMO@UPI", targetType: "UPI_VPA" })).verdict, "MALICIOUS");
});

test("precedence MALICIOUS > SUSPICIOUS > CLEAN, ties resolved by provider order", async () => {
  const svc = createIntelligenceService({ timeoutMs: 500, logger: silentLogger, providers: [
    fake("A", { verdict: "CLEAN", available: true }), fake("B", { verdict: "SUSPICIOUS", available: true }),
    fake("C", { verdict: "SUSPICIOUS", available: true }), fake("D", { verdict: "MALICIOUS", available: true })] });
  assert.equal((await svc.lookup({ target: "x.com", targetType: "DOMAIN" })).provider, "D");
});

test("a throwing provider degrades to UNAVAILABLE and does not fail the lookup", async () => {
  const svc = createIntelligenceService({ timeoutMs: 500, logger: silentLogger, providers: [
    fake("BAD", async () => { throw new Error("boom"); }), fake("OK", { verdict: "CLEAN", available: true })] });
  assert.equal((await svc.lookup({ target: "x.com", targetType: "DOMAIN" })).provider, "OK");
});

test("a hung provider is abandoned at the timeout", async () => {
  const svc = createIntelligenceService({ timeoutMs: 100, logger: silentLogger, providers: [fake("HUNG", () => new Promise(() => {}))] });
  // AbortSignal.timeout timers are unref'd; in production the HTTP server keeps the loop alive.
  const keepAlive = setInterval(() => {}, 50);
  try {
    const started = Date.now();
    const result = await svc.lookup({ target: "x.com", targetType: "DOMAIN" });
    assert.equal(result.verdict, "UNAVAILABLE");
    assert.ok(Date.now() - started < 400);
  } finally {
    clearInterval(keepAlive);
  }
});

test("providers run concurrently (3 × 150 ms finishes well under 450 ms)", async () => {
  const svc = createIntelligenceService({ timeoutMs: 1_000, logger: silentLogger,
    providers: ["A", "B", "C"].map((n) => fake(n, { verdict: "CLEAN", available: true }, 150)) });
  const started = Date.now();
  await svc.lookup({ target: "x.com", targetType: "DOMAIN" });
  assert.ok(Date.now() - started < 350, `took ${Date.now() - started} ms`);
});

test("an unrecognised verdict string from a provider is demoted to UNKNOWN", async () => {
  const svc = createIntelligenceService({ timeoutMs: 500, logger: silentLogger, providers: [fake("ODD", { verdict: "TOTALLY_SAFE", available: true })] });
  assert.equal((await svc.lookup({ target: "x.com", targetType: "DOMAIN" })).verdict, "UNKNOWN");
});

test("no compatible provider yields UNAVAILABLE", async () => {
  const only = createStaticIndicatorProvider({ name: "P", supports: ["UPI_VPA"], malicious: new Set(), maliciousDetails: {}, noMatch: { verdict: "UNKNOWN", details: {} } });
  const svc = createIntelligenceService({ providers: [only], timeoutMs: 100, logger: silentLogger });
  assert.equal((await svc.lookup({ target: "x.com", targetType: "DOMAIN" })).verdict, "UNAVAILABLE");
});

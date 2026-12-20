import assert from "node:assert/strict";
import test from "node:test";
import { createEvidence, generateReasons, toPublicEvidence } from "../src/services/evidence/evidenceService.js";
import { evaluateRisk } from "../src/services/risk/riskEngine.js";
import { scoreToRisk } from "../src/services/risk/riskScoring.js";

test("non-success analysis is UNKNOWN", () => {
  const result = evaluateRisk({ evidence: [], status: "UNREADABLE_QR" });
  assert.equal(result.level, "UNKNOWN");
  assert.equal(result.score, null);
});

test("confirmed malicious intelligence forces HIGH even below the score threshold", () => {
  const evidence = createEvidence([{
    type: "THREAT_INTELLIGENCE", severity: "LOW", status: "DETECTED",
    finding: "x", impact: "y", intelligenceVerdict: "MALICIOUS"
  }]);
  assert.equal(evaluateRisk({ evidence, status: "SUCCESS" }).level, "HIGH");
});

test("hard rule keys off the typed verdict, not the wording of the finding", () => {
  const evidence = createEvidence([{
    type: "THREAT_INTELLIGENCE", severity: "LOW", status: "DETECTED",
    finding: "Threat intelligence returned MALICIOUS.", impact: "y" // prose says MALICIOUS, verdict absent
  }]);
  assert.equal(evaluateRisk({ evidence, status: "SUCCESS" }).level, "LOW");
});

test("score thresholds", () => {
  assert.deepEqual([0, 24, 25, 59, 60].map(scoreToRisk), ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH"]);
});

test("evidence ids are unique and internal fields never reach the wire format", () => {
  const items = createEvidence(Array.from({ length: 50 }, () => ({
    type: "TEXT_PATTERN" as const, finding: "f", impact: "i", intelligenceVerdict: "CLEAN" as const })));
  assert.equal(new Set(items.map((e) => e.id)).size, 50);
  assert.ok(!("intelligenceVerdict" in toPublicEvidence(items[0]!)));
});

test("reasons exclude INFO and non-detected evidence and are capped at six", () => {
  const evidence = createEvidence([
    ...Array.from({ length: 8 }, (_, i) => ({ type: "TEXT_PATTERN" as const, severity: "HIGH" as const, finding: `h${i}`, impact: "" })),
    { type: "TEXT_PATTERN", severity: "INFO", finding: "info", impact: "" },
    { type: "TEXT_PATTERN", severity: "HIGH", status: "NOT_DETECTED", finding: "nd", impact: "" }
  ]);
  assert.deepEqual(generateReasons(evidence), ["h0", "h1", "h2", "h3", "h4", "h5"]);
});

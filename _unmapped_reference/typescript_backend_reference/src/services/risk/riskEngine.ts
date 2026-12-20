import type { AnalysisStatus } from "../../config/constants.js";
import type { AnalyzedEvidence, RiskAssessment } from "../../types/domain.js";
import { calculateConfidence } from "./confidenceService.js";
import { evaluateHardRules } from "./hardSafetyRules.js";
import { calculateScore, scoreToRisk } from "./riskScoring.js";

export const UNKNOWN_RISK: Readonly<RiskAssessment> = Object.freeze({
  level: "UNKNOWN",
  score: null,
  confidence: "LOW"
});

export function evaluateRisk(input: {
  evidence: readonly AnalyzedEvidence[];
  status: AnalysisStatus;
  unavailableChecks?: number;
}): RiskAssessment {
  const { evidence, status, unavailableChecks = 0 } = input;
  if (status !== "SUCCESS") return { ...UNKNOWN_RISK };

  const score = calculateScore(evidence);
  const level = evaluateHardRules(evidence).forceHigh ? "HIGH" : scoreToRisk(score);

  return { level, score, confidence: calculateConfidence({ evidence, unavailableChecks, status }) };
}

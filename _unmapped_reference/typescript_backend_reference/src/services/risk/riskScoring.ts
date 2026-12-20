import type { EvidenceSeverity, RiskLevel } from "../../config/constants.js";
import type { AnalyzedEvidence } from "../../types/domain.js";

const SEVERITY_WEIGHTS: Readonly<Record<EvidenceSeverity, number>> = {
  HIGH: 35,
  MEDIUM: 20,
  LOW: 8,
  INFO: 0
};

const HIGH_THRESHOLD = 60;
const MEDIUM_THRESHOLD = 25;

export function calculateScore(evidence: readonly AnalyzedEvidence[]): number {
  return evidence.reduce(
    (score, item) => (item.status === "DETECTED" ? score + SEVERITY_WEIGHTS[item.severity] : score),
    0
  );
}

export function scoreToRisk(score: number): Exclude<RiskLevel, "UNKNOWN"> {
  if (score >= HIGH_THRESHOLD) return "HIGH";
  if (score >= MEDIUM_THRESHOLD) return "MEDIUM";
  return "LOW";
}

import type { AnalysisStatus, ConfidenceLevel } from "../../config/constants.js";
import type { AnalyzedEvidence } from "../../types/domain.js";

export function calculateConfidence(input: {
  evidence: readonly AnalyzedEvidence[];
  unavailableChecks?: number;
  status: AnalysisStatus;
}): ConfidenceLevel {
  const { evidence, unavailableChecks = 0, status } = input;
  if (status !== "SUCCESS") return "LOW";

  if (unavailableChecks === 0 && evidence.length >= 3) return "HIGH";

  const meaningful = evidence.filter((item) => item.status === "DETECTED" || item.status === "CONFIRMED").length;
  if (meaningful >= 1 && unavailableChecks <= 1) return "MEDIUM";

  return "LOW";
}

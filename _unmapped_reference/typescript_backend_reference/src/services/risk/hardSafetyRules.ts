import type { AnalyzedEvidence } from "../../types/domain.js";

export interface HardRuleOutcome {
  /** A confirmed-malicious intelligence verdict overrides the numeric score. */
  forceHigh: boolean;
  /**
   * Computed but currently NOT applied by the risk engine (the original code had the same
   * gap; see REVIEW.md "D3"). Kept so enabling it is a one-line product decision.
   */
  strongContextMismatch: boolean;
}

export function evaluateHardRules(evidence: readonly AnalyzedEvidence[]): HardRuleOutcome {
  return {
    // Keyed on the typed verdict, not on `/MALICIOUS/i.test(finding)`: matching prose is
    // brittle, and breaks the moment a message is reworded or localised.
    forceHigh: evidence.some(
      (item) =>
        item.type === "THREAT_INTELLIGENCE" &&
        item.status === "DETECTED" &&
        item.intelligenceVerdict === "MALICIOUS"
    ),
    strongContextMismatch: evidence.some((item) => item.type === "CONTEXT_MISMATCH" && item.severity === "HIGH")
  };
}

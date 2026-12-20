import { randomUUID } from "node:crypto";
import type { AnalyzedEvidence, Evidence, EvidenceDraft } from "../../types/domain.js";

/**
 * Applies defaults and mints a collision-resistant id per item. (The previous implementation
 * used `Date.now()` plus a module-level counter: shared mutable state that is not unique
 * across processes or restarts.)
 */
export function createEvidence(drafts: readonly EvidenceDraft[]): AnalyzedEvidence[] {
  return drafts.map((draft) => ({
    id: `ev_${randomUUID()}`,
    type: draft.type,
    severity: draft.severity ?? "INFO",
    status: draft.status ?? "DETECTED",
    source: draft.source ?? "QRTRUST_ANALYZER",
    finding: draft.finding,
    impact: draft.impact,
    ...(draft.metadata ? { metadata: draft.metadata } : {}),
    ...(draft.intelligenceVerdict ? { intelligenceVerdict: draft.intelligenceVerdict } : {})
  }));
}

/** Drops internal-only fields so the wire format is exactly the documented `Evidence` shape. */
export function toPublicEvidence({ intelligenceVerdict: _internal, ...evidence }: AnalyzedEvidence): Evidence {
  return evidence;
}

const MAX_REASONS = 6;

export function generateReasons(evidence: readonly AnalyzedEvidence[]): string[] {
  return evidence
    .filter((item) => item.status === "DETECTED" || item.status === "CONFIRMED")
    .filter((item) => item.severity !== "INFO")
    .map((item) => item.finding)
    .slice(0, MAX_REASONS);
}

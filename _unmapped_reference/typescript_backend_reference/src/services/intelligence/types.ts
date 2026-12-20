import type { ConfidenceLevel, Verdict } from "../../config/constants.js";
import type { JsonObject } from "../../types/domain.js";

export type IntelligenceTargetType = "DOMAIN" | "UPI_VPA";

export interface IntelligenceTarget {
  target: string;
  targetType: IntelligenceTargetType;
}

/** What a provider may return. Deliberately loose: it is untrusted until normalized. */
export interface RawProviderResult {
  target?: string;
  verdict?: unknown;
  confidence?: ConfidenceLevel;
  available?: boolean;
  details?: JsonObject | null;
}

export interface IntelligenceProvider {
  readonly name: string;
  /** The service only dispatches targets of these types to this provider. */
  readonly supports: readonly IntelligenceTargetType[];
  lookup(target: IntelligenceTarget, context: { signal: AbortSignal }): Promise<RawProviderResult>;
}

/** A provider result that has been validated and given a closed-vocabulary verdict. */
export interface IntelligenceVerdict {
  provider: string;
  target: string | null;
  verdict: Verdict;
  confidence: ConfidenceLevel;
  available: boolean;
  details: JsonObject | null;
}

export interface IntelligenceService {
  lookup(target: IntelligenceTarget): Promise<IntelligenceVerdict>;
}

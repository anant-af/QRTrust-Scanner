import type { Verdict } from "../../../config/constants.js";
import type { JsonObject } from "../../../types/domain.js";
import type { IntelligenceProvider, IntelligenceTargetType } from "../types.js";

export interface StaticIndicatorConfig {
  name: string;
  supports: readonly IntelligenceTargetType[];
  malicious: ReadonlySet<string>;
  suspicious?: ReadonlySet<string>;
  maliciousDetails: JsonObject;
  suspiciousDetails?: JsonObject;
  /** What to report for a target that matches no indicator. */
  noMatch: { verdict: Extract<Verdict, "CLEAN" | "UNKNOWN">; details: JsonObject };
}

/**
 * A provider backed by in-memory indicator sets. The three hand-written adapters in the
 * original code were this same algorithm with different data; this is that algorithm once.
 * Real providers (Safe Browsing, VirusTotal, a Mongo-backed blacklist) implement
 * `IntelligenceProvider` directly and are added to the registry in `container.ts`.
 */
export function createStaticIndicatorProvider(config: StaticIndicatorConfig): IntelligenceProvider {
  return {
    name: config.name,
    supports: config.supports,

    async lookup({ target }) {
      // The service has already canonicalised `target` (trimmed, lower-cased).
      if (config.malicious.has(target)) {
        return { target, verdict: "MALICIOUS", confidence: "HIGH", available: true, details: config.maliciousDetails };
      }

      if (config.suspicious?.has(target)) {
        return {
          target,
          verdict: "SUSPICIOUS",
          confidence: "MEDIUM",
          available: true,
          details: config.suspiciousDetails ?? config.maliciousDetails
        };
      }

      return {
        target,
        verdict: config.noMatch.verdict,
        confidence: "LOW",
        available: true,
        details: config.noMatch.details
      };
    }
  };
}

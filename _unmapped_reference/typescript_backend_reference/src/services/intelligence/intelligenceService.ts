import { abortable, errorMessage } from "../../utils/abort.js";
import type { Logger } from "../../utils/logger.js";
import { normalizeVerdict } from "./intelligenceNormalizer.js";
import type {
  IntelligenceProvider,
  IntelligenceService,
  IntelligenceTarget,
  IntelligenceVerdict
} from "./types.js";

export interface IntelligenceServiceOptions {
  /** Consulted in this order; the order breaks ties between equally-ranked verdicts. */
  providers: readonly IntelligenceProvider[];
  timeoutMs: number;
  logger: Logger;
}

/** Highest-severity verdict wins; anything else falls through to "first available". */
const VERDICT_PRECEDENCE = ["MALICIOUS", "SUSPICIOUS", "CLEAN"] as const;

/**
 * Indicators must be compared in canonical form, or trivial variations bypass the blacklist
 * (`Evil.com.`, ` fraud@upi`). A single trailing dot is a valid FQDN spelling of the same host.
 */
function canonicalize({ target, targetType }: IntelligenceTarget): IntelligenceTarget {
  const lowered = target.trim().toLowerCase();
  return { targetType, target: targetType === "DOMAIN" ? lowered.replace(/\.$/, "") : lowered };
}

export function createIntelligenceService({ providers, timeoutMs, logger }: IntelligenceServiceOptions): IntelligenceService {
  async function query(provider: IntelligenceProvider, target: IntelligenceTarget): Promise<IntelligenceVerdict> {
    const signal = AbortSignal.timeout(timeoutMs);

    try {
      return normalizeVerdict(await abortable(provider.lookup(target, { signal }), signal), provider.name);
    } catch (error) {
      // A failing or slow provider degrades to UNAVAILABLE; it never fails the whole analysis.
      logger.warn("intelligence provider failed", { provider: provider.name, reason: errorMessage(error) });
      return normalizeVerdict(
        {
          target: target.target,
          verdict: "UNAVAILABLE",
          available: false,
          confidence: "LOW",
          details: { reason: errorMessage(error) }
        },
        provider.name
      );
    }
  }

  return {
    async lookup(request) {
      const target = canonicalize(request);
      const compatible = providers.filter((provider) => provider.supports.includes(target.targetType));

      if (compatible.length === 0) {
        return normalizeVerdict(
          {
            verdict: "UNAVAILABLE",
            available: false,
            details: { reason: "No compatible intelligence provider is configured." }
          },
          "INTELLIGENCE_SERVICE"
        );
      }

      // Providers are independent network services: query them concurrently. `Promise.all`
      // preserves array order, so tie-breaking is identical to the sequential original.
      const results = await Promise.all(compatible.map((provider) => query(provider, target)));

      for (const verdict of VERDICT_PRECEDENCE) {
        const hit = results.find((result) => result.verdict === verdict);
        if (hit) return hit;
      }

      return results.find((result) => result.available) ?? results[0]!;
    }
  };
}

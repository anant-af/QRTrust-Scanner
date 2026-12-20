import type { AnalysisMode } from "../../config/constants.js";
import type { EvidenceDraft, PayloadAnalyzer, RedirectTrace } from "../../types/domain.js";
import type { IntelligenceService, IntelligenceVerdict } from "../intelligence/types.js";
import type { RedirectTracer } from "./redirectService.js";
import { parseAndNormalizeUrl } from "./urlNormalizer.js";
import { analyzeUrlStructure } from "./urlStructureAnalyzer.js";

/** QUICK deliberately skips the network round-trips of redirect tracing. */
const MODES_THAT_TRACE_REDIRECTS: ReadonlySet<AnalysisMode> = new Set(["AUTO", "STANDARD", "DEEP"]);

export interface UrlAnalyzerDeps {
  intelligence: IntelligenceService;
  redirects: RedirectTracer;
}

export function createUrlAnalyzer({ intelligence, redirects }: UrlAnalyzerDeps): PayloadAnalyzer {
  return {
    async analyze(payload, mode) {
      const url = parseAndNormalizeUrl(payload.normalized);

      // The reputation lookup and the redirect trace are independent network calls: run them
      // concurrently so latency is max(a, b) instead of a + b.
      const [verdict, redirect] = await Promise.all([
        intelligence.lookup({ target: url.hostname, targetType: "DOMAIN" }),
        MODES_THAT_TRACE_REDIRECTS.has(mode) ? redirects.trace(url.href) : Promise.resolve(null)
      ]);

      return {
        details: { kind: "URL", url, redirect },
        evidence: [
          ...analyzeUrlStructure(url),
          threatIntelligenceEvidence(verdict),
          ...(redirect ? redirectEvidence(redirect) : [])
        ]
      };
    }
  };
}

function threatIntelligenceEvidence(result: IntelligenceVerdict): EvidenceDraft {
  // PRESERVED LEGACY BEHAVIOUR (see REVIEW.md §4, "D1"): every verdict other than UNKNOWN /
  // UNAVAILABLE, including CLEAN, is recorded as DETECTED. A CLEAN result therefore adds
  // MEDIUM weight to the risk score. The fix is to narrow this to MALICIOUS | SUSPICIOUS.
  if (result.verdict !== "UNKNOWN" && result.verdict !== "UNAVAILABLE") {
    return {
      type: "THREAT_INTELLIGENCE",
      severity: result.verdict === "MALICIOUS" ? "HIGH" : "MEDIUM",
      status: "DETECTED",
      source: result.provider,
      finding: `Threat intelligence returned ${result.verdict}.`,
      impact: "External intelligence contributes to the overall risk assessment.",
      metadata: result.details,
      intelligenceVerdict: result.verdict
    };
  }

  return {
    type: "THREAT_INTELLIGENCE",
    severity: "INFO",
    status: "UNAVAILABLE",
    source: result.provider,
    finding: "External threat intelligence was unavailable.",
    impact: "Confidence may be reduced because this check could not be completed."
  };
}

function redirectEvidence(redirect: RedirectTrace): EvidenceDraft[] {
  const evidence: EvidenceDraft[] = [];

  if (redirect.redirected) {
    evidence.push({
      type: "REDIRECT_ANALYSIS",
      severity: "MEDIUM",
      status: "DETECTED",
      source: "REDIRECT_ANALYZER",
      finding: `The URL redirected ${redirect.hops.length - 1} time(s).`,
      impact: "The visible QR destination is not necessarily the final destination.",
      metadata: { finalUrl: redirect.finalUrl }
    });
  }

  if (redirect.status === "UNAVAILABLE") {
    evidence.push({
      type: "REDIRECT_ANALYSIS",
      severity: "INFO",
      status: "UNAVAILABLE",
      source: "REDIRECT_ANALYZER",
      finding: redirect.reason ?? "Redirect verification could not be completed.",
      impact: "Redirect verification could not be completed."
    });
  }

  return evidence;
}

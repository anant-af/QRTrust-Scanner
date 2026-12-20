import type { EvidenceDraft, PayloadAnalyzer } from "../../types/domain.js";
import { errorMessage } from "../../utils/abort.js";
import type { IntelligenceService } from "../intelligence/types.js";
import { canonicalizeUpi } from "./upiCanonicalizer.js";
import { parseUpi } from "./upiParser.js";

const SOURCE = "UPI_PARSER";

/**
 * Sentinel looked up when a UPI payload has no payee address. Kept (rather than skipping the
 * lookup) so the response is identical to the original implementation.
 */
const MISSING_VPA = "UNKNOWN";

const info = (type: "UPI_VALIDATION" | "UPI_PAYEE", finding: string, impact: string): EvidenceDraft => ({
  type,
  severity: "INFO",
  status: "NOT_DETECTED",
  source: SOURCE,
  finding,
  impact
});

export function createUpiAnalyzer({ intelligence }: { intelligence: IntelligenceService }): PayloadAnalyzer {
  return {
    async analyze(payload) {
      let parsed;
      try {
        parsed = parseUpi(payload.normalized);
      } catch (error) {
        return {
          details: { kind: "UPI", parsed: null, canonical: null },
          evidence: [
            {
              type: "UPI_VALIDATION",
              severity: "HIGH",
              status: "DETECTED",
              source: SOURCE,
              finding: errorMessage(error),
              impact: "The payment payload cannot be reliably interpreted."
            }
          ]
        };
      }

      const evidence: EvidenceDraft[] = [];

      evidence.push(
        parsed.vpa
          ? info("UPI_VALIDATION", "The UPI payload contains a VPA.", "The payment destination can be inspected.")
          : {
              type: "UPI_VALIDATION",
              severity: "HIGH",
              status: "DETECTED",
              source: SOURCE,
              finding: "The UPI payload does not contain a payee address (VPA).",
              impact: "The payment destination cannot be reliably identified."
            }
      );

      if (parsed.amount) {
        evidence.push(
          info(
            "UPI_VALIDATION",
            `The payment specifies an amount of ${parsed.amount}.`,
            "The user should verify the amount before authorizing payment."
          )
        );
      }

      if (parsed.payeeName) {
        evidence.push(
          info(
            "UPI_PAYEE",
            `The payload claims the payee name "${parsed.payeeName}".`,
            "The displayed payee identity should be compared with the physical context."
          )
        );
      }

      const result = await intelligence.lookup({ target: parsed.vpa || MISSING_VPA, targetType: "UPI_VPA" });

      if (result.verdict === "MALICIOUS" || result.verdict === "SUSPICIOUS") {
        evidence.push({
          type: "THREAT_INTELLIGENCE",
          severity: result.verdict === "MALICIOUS" ? "HIGH" : "MEDIUM",
          status: "DETECTED",
          source: result.provider,
          finding: `Threat intelligence returned ${result.verdict} for the payment destination.`,
          impact: "The payment destination requires increased scrutiny.",
          metadata: result.details,
          intelligenceVerdict: result.verdict
        });
      } else if (result.verdict === "UNAVAILABLE" || result.verdict === "UNKNOWN") {
        // PRESERVED LEGACY BEHAVIOUR (REVIEW.md §4, "D2"): "no match" is reported as UNAVAILABLE.
        evidence.push({
          type: "THREAT_INTELLIGENCE",
          severity: "INFO",
          status: "UNAVAILABLE",
          source: result.provider,
          finding: "Payment-destination threat intelligence was unavailable.",
          impact: "Confidence may be reduced."
        });
      }

      return {
        details: { kind: "UPI", parsed, canonical: canonicalizeUpi(parsed) },
        evidence
      };
    }
  };
}

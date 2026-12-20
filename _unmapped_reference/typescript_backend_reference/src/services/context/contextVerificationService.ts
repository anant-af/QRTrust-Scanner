import type { ContextVerification } from "../../config/constants.js";
import type { AnalysisDetails, CanonicalPayload, ContextVerificationResult, EvidenceDraft } from "../../types/domain.js";
import type { AnalyzeContext } from "../../schemas/scanSchemas.js";

const normalize = (value: string | null | undefined): string => (value ?? "").trim().toLowerCase();

type Outcome = Exclude<ContextVerification, "NOT_PERFORMED">;
type Verifier = (claimedName: string, context: AnalyzeContext, payload: CanonicalPayload) => Outcome;

/**
 * One verifier per analysis kind, keyed by `AnalysisDetails["kind"]`. Adding a payload type
 * makes the compiler demand a verifier here.
 *
 * NOTE: these are substring heuristics and are *spoofable* (REVIEW.md, "R3"): a phishing host
 * such as `abc-cafe-login.example` "matches" the claimed name "ABC Cafe". A MATCH is INFO-level
 * and never lowers the risk score, which is what keeps this safe today.
 */
const verifiers: { [K in AnalysisDetails["kind"]]: (details: Extract<AnalysisDetails, { kind: K }>) => Verifier } = {
  UPI: (details) => (claimedName) => {
    const payee = normalize(details.parsed?.payeeName);
    const vpa = normalize(details.parsed?.vpa);

    if (claimedName && payee) {
      return payee.includes(claimedName) || claimedName.includes(payee) ? "MATCH" : "MISMATCH";
    }

    if (claimedName && vpa) {
      const localPart = vpa.split("@")[0] ?? "";
      return localPart.includes(claimedName.replace(/\s+/g, "")) ? "MATCH" : "INCONCLUSIVE";
    }

    return "INCONCLUSIVE";
  },

  URL: (details) => (claimedName) => {
    const hostname = normalize(details.url.hostname);
    if (!claimedName || !hostname) return "INCONCLUSIVE";

    const matched = claimedName
      .split(/\s+/)
      .filter(Boolean)
      .some((token) => token.length >= 3 && hostname.includes(token));

    return matched ? "MATCH" : "INCONCLUSIVE";
  },

  TEXT: () => (_claimedName, context, payload) => {
    if (!context.description) return "INCONCLUSIVE";
    return normalize(payload.raw).includes(normalize(context.description)) ? "MATCH" : "INCONCLUSIVE";
  }
};

const SOURCE = "CONTEXT_VERIFIER";

const evidenceFor: Record<Outcome, EvidenceDraft> = {
  MATCH: {
    type: "CONTEXT_MATCH",
    severity: "INFO",
    status: "CONFIRMED",
    source: SOURCE,
    finding: "Available QR information is consistent with the supplied context.",
    impact: "The match supports contextual consistency but does not guarantee safety."
  },
  MISMATCH: {
    type: "CONTEXT_MISMATCH",
    severity: "HIGH",
    status: "DETECTED",
    source: SOURCE,
    finding: "The QR destination information does not match the claimed context.",
    impact: "The physical context and digital destination may not refer to the same entity."
  },
  INCONCLUSIVE: {
    type: "CONTEXT_MATCH",
    severity: "INFO",
    status: "UNAVAILABLE",
    source: SOURCE,
    finding: "The supplied context could not be conclusively verified.",
    impact: "Context verification is inconclusive and should not be interpreted as a safety signal."
  }
};

export function verifyContext(
  context: AnalyzeContext | undefined,
  payload: CanonicalPayload,
  details: AnalysisDetails
): ContextVerificationResult {
  if (!context) return { provided: false, verification: "NOT_PERFORMED", evidence: [] };

  // `as` is confined to this one line: `details.kind` has just selected the matching verifier.
  const verify = (verifiers[details.kind] as (d: AnalysisDetails) => Verifier)(details);
  const verification = verify(normalize(context.claimedName), context, payload);

  return { provided: true, verification, evidence: [{ ...evidenceFor[verification] }] };
}

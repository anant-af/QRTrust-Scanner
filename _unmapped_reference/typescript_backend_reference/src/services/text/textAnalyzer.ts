import type { EvidenceDraft, PayloadAnalyzer } from "../../types/domain.js";

interface TextPattern {
  readonly regex: RegExp;
  readonly severity: "HIGH" | "MEDIUM" | "LOW";
  readonly finding: string;
  readonly impact: string;
}

// Patterns are deliberately non-global and linear-time, so `.test` is stateless and ReDoS-safe.
const PATTERNS: readonly TextPattern[] = [
  {
    regex: /\b(urgent|immediately|act now|verify now)\b/i,
    severity: "MEDIUM",
    finding: "The text uses urgency-oriented language.",
    impact: "Urgency can pressure users into acting before verifying the destination."
  },
  {
    regex: /\b(password|otp|one[- ]time password|pin)\b/i,
    severity: "HIGH",
    finding: "The text requests or references sensitive authentication information.",
    impact: "Users should not disclose authentication secrets through an untrusted QR workflow."
  },
  {
    regex: /\b(pay|payment|transfer|send money|upi)\b/i,
    severity: "MEDIUM",
    finding: "The text contains payment-related instructions.",
    impact: "Payment instructions should be verified against the expected merchant or recipient."
  },
  {
    regex: /\bhttps?:\/\/\S+/i,
    severity: "LOW",
    finding: "The text contains a web URL.",
    impact: "Embedded URLs may lead users to a different destination than the surrounding physical context suggests."
  }
];

const SOURCE = "TEXT_ANALYZER";

export function createTextAnalyzer(): PayloadAnalyzer {
  return {
    analyze(payload) {
      const matches = PATTERNS.filter(({ regex }) => regex.test(payload.raw)).map(
        ({ severity, finding, impact }): EvidenceDraft => ({
          type: "TEXT_PATTERN",
          severity,
          status: "DETECTED",
          source: SOURCE,
          finding,
          impact
        })
      );

      const evidence: EvidenceDraft[] =
        matches.length > 0
          ? matches
          : [
              {
                type: "TEXT_PATTERN",
                severity: "INFO",
                status: "NOT_DETECTED",
                source: SOURCE,
                finding: "No configured suspicious text patterns were detected.",
                impact: "Pattern analysis alone does not establish that the text is safe."
              }
            ];

      return { details: { kind: "TEXT", textLength: payload.raw.length }, evidence };
    }
  };
}

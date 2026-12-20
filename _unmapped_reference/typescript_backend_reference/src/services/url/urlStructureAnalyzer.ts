import { isIP } from "node:net";
import type { EvidenceDraft, ParsedUrl } from "../../types/domain.js";
import { stripIpv6Brackets } from "../../utils/hostname.js";

type Severity = Extract<EvidenceDraft["severity"], "HIGH" | "MEDIUM" | "LOW">;

interface StructureRule {
  readonly matches: (url: ParsedUrl) => boolean;
  readonly severity: Severity;
  readonly finding: string;
  readonly impact: string;
}

/** Order is significant: it is the order findings appear in the response. */
const RULES: readonly StructureRule[] = [
  {
    // Bracketed IPv6 literals (`[2001:db8::1]`) must be unwrapped or `isIP` rejects them.
    matches: ({ hostname }) => isIP(stripIpv6Brackets(hostname)) !== 0,
    severity: "HIGH",
    finding: "The URL uses an IP address instead of a conventional domain name.",
    impact: "This can make the destination harder to identify and verify."
  },
  {
    matches: ({ hostname }) => hostname.split(".").length >= 5,
    severity: "MEDIUM",
    finding: "The hostname contains an unusually deep subdomain structure.",
    impact: "Deep subdomains can make a destination harder to recognize."
  },
  {
    matches: ({ href }) => /%[0-9a-f]{2}/i.test(href),
    severity: "LOW",
    finding: "The URL contains percent-encoded characters.",
    impact: "Encoding can reduce readability and should be considered during verification."
  },
  {
    matches: ({ href }) => href.length > 500,
    severity: "MEDIUM",
    finding: "The URL is unusually long.",
    impact: "Very long URLs can conceal important destination details."
  }
];

const SOURCE = "URL_STRUCTURE_ANALYZER";

export function analyzeUrlStructure(url: ParsedUrl): EvidenceDraft[] {
  const findings = RULES.filter((rule) => rule.matches(url)).map(
    ({ severity, finding, impact }): EvidenceDraft => ({
      type: "URL_STRUCTURE",
      severity,
      status: "DETECTED",
      source: SOURCE,
      finding,
      impact
    })
  );

  if (findings.length > 0) return findings;

  return [
    {
      type: "URL_STRUCTURE",
      severity: "INFO",
      status: "NOT_DETECTED",
      source: SOURCE,
      finding: "No basic structural anomaly was detected.",
      impact: "Structural analysis alone does not establish that the destination is safe."
    }
  ];
}

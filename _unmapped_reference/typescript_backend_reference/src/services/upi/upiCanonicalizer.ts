import type { ParsedUpi } from "../../types/domain.js";

export function canonicalizeUpi(parsed: ParsedUpi): string {
  const params = new URLSearchParams();

  const orderedFields: ReadonlyArray<readonly [string, string | null]> = [
    ["pa", parsed.vpa],
    ["pn", parsed.payeeName],
    ["am", parsed.amount],
    ["cu", parsed.currency],
    ["tr", parsed.transactionReference],
    ["tn", parsed.transactionNote],
    ["mc", parsed.categoryCode]
  ];

  for (const [key, value] of orderedFields) {
    if (value) params.set(key, value.trim());
  }

  return `upi://pay?${params.toString()}`;
}

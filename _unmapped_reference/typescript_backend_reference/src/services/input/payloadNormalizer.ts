import type { QrType } from "../../config/constants.js";
import type { CanonicalPayload, PayloadSource } from "../../types/domain.js";

export type NormalizeResult =
  | { valid: true; payload: CanonicalPayload }
  | { valid: false; status: "INVALID_PAYLOAD"; reason: string };

/** Total over non-empty input: anything that is not a URL or a UPI URI is plain text. */
export function classifyRawPayload(raw: string): QrType {
  if (/^https?:\/\//i.test(raw)) return "URL";
  if (/^upi:/i.test(raw)) return "UPI";
  return "TEXT";
}

export function normalizePayload(rawPayload: string | null | undefined, source: PayloadSource): NormalizeResult {
  const raw = String(rawPayload ?? "").trim();

  if (!raw) {
    return { valid: false, status: "INVALID_PAYLOAD", reason: "Payload is empty." };
  }

  const type = classifyRawPayload(raw);

  switch (type) {
    case "URL": {
      const normalized = URL.canParse(raw) ? new URL(raw).toString() : null;
      return normalized === null
        ? { valid: false, status: "INVALID_PAYLOAD", reason: "The supplied URL is malformed." }
        : { valid: true, payload: { type, raw, normalized, source } };
    }
    case "UPI":
      return {
        valid: true,
        payload: { type, raw, normalized: raw.replace(/^upi:\/\/pay\?/i, "upi://pay?"), source }
      };
    case "TEXT":
      return { valid: true, payload: { type, raw, normalized: raw, source } };
  }
}

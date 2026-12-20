import { VERDICTS, type Verdict } from "../../config/constants.js";
import type { IntelligenceVerdict, RawProviderResult } from "./types.js";

const KNOWN_VERDICTS: ReadonlySet<unknown> = new Set(VERDICTS);

const isVerdict = (value: unknown): value is Verdict => KNOWN_VERDICTS.has(value);

/** Never trust a provider: unknown verdict strings degrade to UNKNOWN instead of propagating. */
export function normalizeVerdict(result: RawProviderResult | undefined, provider: string): IntelligenceVerdict {
  const verdict = isVerdict(result?.verdict) ? result.verdict : "UNKNOWN";

  return {
    provider,
    target: result?.target ?? null,
    verdict,
    confidence: result?.confidence ?? "LOW",
    available: result?.available ?? verdict !== "UNAVAILABLE",
    details: result?.details ?? null
  };
}

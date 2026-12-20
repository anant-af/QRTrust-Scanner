import type { CanonicalPayload } from "../../types/domain.js";
import { errors } from "../../utils/errors.js";
import { normalizePayload, type NormalizeResult } from "./payloadNormalizer.js";
import type { QrDecoder } from "./qrDecoderService.js";

export type ResolvedInput =
  | { resolved: true; payload: CanonicalPayload }
  | { resolved: false; status: "UNREADABLE_QR" | "INVALID_PAYLOAD"; reason: string };

export type InputResolver = (input: { payload?: string | undefined; imageBuffer?: Buffer | undefined }) => Promise<ResolvedInput>;

const fromNormalized = (result: NormalizeResult): ResolvedInput =>
  result.valid
    ? { resolved: true, payload: result.payload }
    : { resolved: false, status: result.status, reason: result.reason };

/** An explicit `payload` always wins over an uploaded image (this is the original precedence). */
export function createInputResolver(decoder: QrDecoder): InputResolver {
  return async ({ payload, imageBuffer }) => {
    const text = payload?.trim();
    if (text) return fromNormalized(normalizePayload(text, "DECODED_PAYLOAD"));

    if (!imageBuffer) {
      throw errors.invalidRequest("At least one of payload or QR image must be supplied.");
    }

    const decoded = await decoder.decode(imageBuffer);
    if (!decoded.success) return { resolved: false, status: "UNREADABLE_QR", reason: decoded.reason };

    return fromNormalized(normalizePayload(decoded.payload, "IMAGE_DECODER"));
  };
}

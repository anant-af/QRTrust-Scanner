import { z } from "zod";
import { ANALYSIS_MODES, CONTEXT_TYPES, MAX_PAYLOAD_LENGTH } from "../config/constants.js";
import { errors } from "../utils/errors.js";

const text = (max: number) => z.string().trim().min(1).max(max);

export const contextSchema = z.strictObject({
  contextType: z.enum(CONTEXT_TYPES),
  claimedName: text(256).optional(),
  claimedAction: text(256).optional(),
  category: text(128).optional(),
  amount: z.union([z.number().nonnegative(), text(64)]).optional(),
  location: z.union([text(256), z.strictObject({ latitude: z.number(), longitude: z.number() })]).optional(),
  description: text(1_024).optional()
});

export type AnalyzeContext = z.infer<typeof contextSchema>;

const payloadField = text(MAX_PAYLOAD_LENGTH);
const modeField = z.enum(ANALYSIS_MODES);

/** `application/json` bodies. Unknown keys are rejected. */
const jsonBodySchema = z.strictObject({
  payload: payloadField.optional(),
  mode: modeField.optional(),
  context: contextSchema.optional()
});

/** HTML forms send empty strings for blank inputs; treat them as "not provided". */
const blankToUndefined = (value: unknown) => (value === "" ? undefined : value);

/** `multipart/form-data` fields. `context` arrives as a JSON string. Unknown fields are ignored. */
const multipartBodySchema = z.object({
  payload: z.preprocess(blankToUndefined, payloadField.optional()),
  mode: z.preprocess(blankToUndefined, modeField.optional()),
  context: z.preprocess(
    blankToUndefined,
    z
      .string()
      .max(MAX_PAYLOAD_LENGTH)
      .transform((raw, ctx) => {
        try {
          return JSON.parse(raw) as unknown;
        } catch {
          ctx.addIssue({ code: "custom", message: "context must be valid JSON" });
          return z.NEVER;
        }
      })
      .pipe(contextSchema)
      .optional()
  )
});

export interface AnalyzeInput {
  payload?: string | undefined;
  mode?: (typeof ANALYSIS_MODES)[number] | undefined;
  context?: AnalyzeContext | undefined;
}

export function parseAnalyzeBody(body: unknown, { isMultipart, hasFile }: { isMultipart: boolean; hasFile: boolean }): AnalyzeInput {
  const input = (isMultipart ? multipartBodySchema : jsonBodySchema).parse(body ?? {});

  if (!input.payload && !hasFile) {
    throw errors.invalidRequest("At least one of payload or QR image must be supplied.");
  }

  return input;
}

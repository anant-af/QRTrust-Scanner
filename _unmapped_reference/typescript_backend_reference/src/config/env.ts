import { z } from "zod";
import { ANALYSIS_MODES } from "./constants.js";

/** Treat an empty string (`PORT=`) exactly like an unset variable. */
const unsetIfBlank = (value: unknown): unknown => (value === "" ? undefined : value);

const integer = (fallback: number, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) =>
  z.preprocess(
    unsetIfBlank,
    z
      .string()
      .regex(/^\d+$/, "must be a non-negative integer")
      .transform(Number)
      .pipe(z.number().min(min).max(max))
      .default(fallback)
  );

const boolean = (fallback: boolean) =>
  z.preprocess(
    unsetIfBlank,
    z
      .enum(["true", "false"])
      .transform((value) => value === "true")
      .default(fallback)
  );

const string = <T extends string>(fallback: T) =>
  z.preprocess(unsetIfBlank, z.string().trim().min(1).default(fallback));

const portList = (fallback: readonly number[]) =>
  z.preprocess(
    unsetIfBlank,
    z
      .string()
      .transform((value) => value.split(",").map((part) => part.trim()))
      .pipe(z.array(z.string().regex(/^\d+$/).transform(Number).pipe(z.number().min(1).max(65_535))).min(1))
      .default([...fallback])
  );

const envSchema = z.object({
  NODE_ENV: z.preprocess(unsetIfBlank, z.enum(["development", "test", "production"]).default("development")),
  PORT: integer(5000, { max: 65_535 }),
  HOST: string("0.0.0.0"),
  API_PREFIX: z.preprocess(unsetIfBlank, z.string().regex(/^\/[\w\-/]*$/).default("/api/v1")),
  TRUST_PROXY: integer(0, { max: 10 }),

  MAX_QR_IMAGE_BYTES: integer(5 * 1024 * 1024, { min: 1 }),
  QR_MAX_INPUT_PIXELS: integer(50_000_000, { min: 1 }),
  QR_MAX_DIMENSION: integer(1_600, { min: 64, max: 8_192 }),
  QR_DECODE_TIMEOUT_MS: integer(5_000, { min: 1 }),
  QR_DECODE_CONCURRENCY: integer(2, { min: 1, max: 32 }),
  QR_DECODE_MAX_QUEUED: integer(16),
  RATE_LIMIT_MAX: integer(60),
  RATE_LIMIT_WINDOW_MS: integer(60_000, { min: 1 }),

  DEFAULT_ANALYSIS_MODE: z.preprocess(unsetIfBlank, z.enum(ANALYSIS_MODES).default("AUTO")),
  ENABLE_REDIRECT_ANALYSIS: boolean(true),
  MAX_REDIRECT_HOPS: integer(5, { min: 1, max: 20 }),
  REDIRECT_TIMEOUT_MS: integer(5_000, { min: 1 }),
  REDIRECT_TOTAL_TIMEOUT_MS: integer(10_000, { min: 1 }),
  REDIRECT_ALLOWED_PORTS: portList([80, 443]),
  REDIRECT_ALLOW_PRIVATE_ADDRESSES: boolean(false),
  INTELLIGENCE_TIMEOUT_MS: integer(3_000, { min: 1 })
});

export interface Env {
  readonly nodeEnv: "development" | "test" | "production";
  readonly isProduction: boolean;
  readonly port: number;
  readonly host: string;
  readonly apiPrefix: string;
  readonly trustProxy: number;
  readonly maxQrImageBytes: number;
  readonly qr: {
    readonly maxInputPixels: number;
    readonly maxDimension: number;
    readonly decodeTimeoutMs: number;
    readonly decodeConcurrency: number;
    readonly decodeMaxQueued: number;
  };
  readonly rateLimit: { readonly max: number; readonly windowMs: number };
  readonly defaultAnalysisMode: (typeof ANALYSIS_MODES)[number];
  readonly redirect: {
    readonly enabled: boolean;
    readonly maxHops: number;
    readonly hopTimeoutMs: number;
    readonly totalTimeoutMs: number;
    readonly allowedPorts: ReadonlySet<number>;
    readonly allowPrivateAddresses: boolean;
  };
  readonly intelligenceTimeoutMs: number;
}

/**
 * Parses and validates the environment once, at startup. A bad value fails fast with a
 * readable message instead of silently becoming `0` / `false` at runtime.
 */
export function loadEnv(source: NodeJS.ProcessEnv = process.env): Env {
  const parsed = envSchema.safeParse(source);

  if (!parsed.success) {
    const problems = parsed.error.issues
      .map((issue) => `  - ${issue.path.join(".") || "(root)"}: ${issue.message}`)
      .join("\n");
    throw new Error(`Invalid environment configuration:\n${problems}`);
  }

  const v = parsed.data;

  return Object.freeze({
    nodeEnv: v.NODE_ENV,
    isProduction: v.NODE_ENV === "production",
    port: v.PORT,
    host: v.HOST,
    apiPrefix: v.API_PREFIX,
    trustProxy: v.TRUST_PROXY,
    maxQrImageBytes: v.MAX_QR_IMAGE_BYTES,
    qr: {
      maxInputPixels: v.QR_MAX_INPUT_PIXELS,
      maxDimension: v.QR_MAX_DIMENSION,
      decodeTimeoutMs: v.QR_DECODE_TIMEOUT_MS,
      decodeConcurrency: v.QR_DECODE_CONCURRENCY,
      decodeMaxQueued: v.QR_DECODE_MAX_QUEUED
    },
    rateLimit: { max: v.RATE_LIMIT_MAX, windowMs: v.RATE_LIMIT_WINDOW_MS },
    defaultAnalysisMode: v.DEFAULT_ANALYSIS_MODE,
    redirect: {
      enabled: v.ENABLE_REDIRECT_ANALYSIS,
      maxHops: v.MAX_REDIRECT_HOPS,
      hopTimeoutMs: v.REDIRECT_TIMEOUT_MS,
      totalTimeoutMs: v.REDIRECT_TOTAL_TIMEOUT_MS,
      allowedPorts: new Set(v.REDIRECT_ALLOWED_PORTS),
      allowPrivateAddresses: v.REDIRECT_ALLOW_PRIVATE_ADDRESSES
    },
    intelligenceTimeoutMs: v.INTELLIGENCE_TIMEOUT_MS
  });
}

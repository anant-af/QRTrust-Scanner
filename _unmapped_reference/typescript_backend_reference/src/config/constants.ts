/**
 * Single source of truth for every closed vocabulary in the service.
 * Each tuple is frozen at runtime and its element type is derived from it, so the
 * runtime validators (zod) and the compile-time types can never drift apart.
 */
export const API_VERSION = "v1" as const;

export const QR_TYPES = Object.freeze(["URL", "UPI", "TEXT"] as const);
export type QrType = (typeof QR_TYPES)[number];

export const ANALYSIS_MODES = Object.freeze(["AUTO", "QUICK", "STANDARD", "DEEP"] as const);
export type AnalysisMode = (typeof ANALYSIS_MODES)[number];

export const ANALYSIS_STATUSES = Object.freeze([
  "SUCCESS",
  "UNREADABLE_QR",
  "INVALID_PAYLOAD",
  "UNSUPPORTED_TYPE",
  "ANALYSIS_FAILED",
  "UNKNOWN"
] as const);
export type AnalysisStatus = (typeof ANALYSIS_STATUSES)[number];

export const RISK_LEVELS = Object.freeze(["LOW", "MEDIUM", "HIGH", "UNKNOWN"] as const);
export type RiskLevel = (typeof RISK_LEVELS)[number];

export const CONFIDENCE_LEVELS = Object.freeze(["HIGH", "MEDIUM", "LOW"] as const);
export type ConfidenceLevel = (typeof CONFIDENCE_LEVELS)[number];

export const CONTEXT_TYPES = Object.freeze([
  "MERCHANT_PAYMENT",
  "AUTHENTICATION",
  "INFORMATION_ACCESS",
  "GENERAL"
] as const);
export type ContextType = (typeof CONTEXT_TYPES)[number];

export const CONTEXT_VERIFICATIONS = Object.freeze([
  "MATCH",
  "MISMATCH",
  "NOT_PERFORMED",
  "INCONCLUSIVE"
] as const);
export type ContextVerification = (typeof CONTEXT_VERIFICATIONS)[number];

export const VERDICTS = Object.freeze([
  "MALICIOUS",
  "SUSPICIOUS",
  "CLEAN",
  "UNKNOWN",
  "UNAVAILABLE"
] as const);
export type Verdict = (typeof VERDICTS)[number];

export const EVIDENCE_SEVERITIES = Object.freeze(["HIGH", "MEDIUM", "LOW", "INFO"] as const);
export type EvidenceSeverity = (typeof EVIDENCE_SEVERITIES)[number];

export const EVIDENCE_STATUSES = Object.freeze([
  "DETECTED",
  "CONFIRMED",
  "NOT_DETECTED",
  "UNAVAILABLE"
] as const);
export type EvidenceStatus = (typeof EVIDENCE_STATUSES)[number];

export const EVIDENCE_TYPES = Object.freeze([
  "MALFORMED_PAYLOAD",
  "URL_STRUCTURE",
  "THREAT_INTELLIGENCE",
  "REDIRECT_ANALYSIS",
  "UPI_VALIDATION",
  "UPI_PAYEE",
  "TEXT_PATTERN",
  "CONTEXT_MATCH",
  "CONTEXT_MISMATCH"
] as const);
export type EvidenceType = (typeof EVIDENCE_TYPES)[number];

/** Hard input bounds. A QR code cannot physically carry more than 7,089 characters. */
export const MAX_PAYLOAD_LENGTH = 8_192;
export const JSON_BODY_LIMIT = "32kb";

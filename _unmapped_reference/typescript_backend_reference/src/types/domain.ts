import type {
  AnalysisMode,
  AnalysisStatus,
  ConfidenceLevel,
  ContextVerification,
  EvidenceSeverity,
  EvidenceStatus,
  EvidenceType,
  QrType,
  RiskLevel,
  Verdict
} from "../config/constants.js";

export type JsonObject = Record<string, unknown>;

/* ── Payloads ─────────────────────────────────────────────────────────── */

export type PayloadSource = "IMAGE_DECODER" | "DECODED_PAYLOAD";

export interface CanonicalPayload {
  readonly type: QrType;
  readonly raw: string;
  readonly normalized: string;
  readonly source: PayloadSource;
}

/* ── Evidence ─────────────────────────────────────────────────────────── */

/** What analyzers emit. Defaults are applied (and ids minted) by `createEvidence`. */
export interface EvidenceDraft {
  type: EvidenceType;
  severity?: EvidenceSeverity;
  status?: EvidenceStatus;
  source?: string;
  finding: string;
  impact: string;
  metadata?: JsonObject | null;
  /**
   * Machine-readable verdict for THREAT_INTELLIGENCE evidence. Internal only: hard safety
   * rules key off this instead of regex-matching the human-readable `finding` string.
   * It is stripped before the evidence is serialized (see `toPublicEvidence`).
   */
  intelligenceVerdict?: Verdict;
}

/** Wire format of a single piece of evidence. */
export interface Evidence {
  id: string;
  type: EvidenceType;
  severity: EvidenceSeverity;
  status: EvidenceStatus;
  source: string;
  finding: string;
  impact: string;
  metadata?: JsonObject;
}

/** Evidence as it travels between internal services. */
export interface AnalyzedEvidence extends Evidence {
  intelligenceVerdict?: Verdict;
}

/* ── Analyzer outputs ─────────────────────────────────────────────────── */

export interface ParsedUrl {
  href: string;
  protocol: string;
  hostname: string;
  port: string | null;
  pathname: string;
  search: string;
  hashPresent: boolean;
}

export interface RedirectHop {
  from: string;
  statusCode: number;
  location: string | null;
}

export interface RedirectTrace {
  status: "SUCCESS" | "UNAVAILABLE";
  redirected: boolean;
  hops: RedirectHop[];
  finalUrl: string;
  reason?: string;
}

export interface ParsedUpi {
  vpa: string | null;
  payeeName: string | null;
  amount: string | null;
  currency: string | null;
  transactionReference: string | null;
  transactionNote: string | null;
  categoryCode: string | null;
  rawParameters: Record<string, string>;
}

/** Discriminated by `kind`, so consumers narrow without casts. */
export type AnalysisDetails =
  | { kind: "URL"; url: ParsedUrl; redirect: RedirectTrace | null }
  | { kind: "UPI"; parsed: ParsedUpi | null; canonical: string | null }
  | { kind: "TEXT"; textLength: number };

export interface AnalyzerResult {
  details: AnalysisDetails;
  evidence: EvidenceDraft[];
}

export interface PayloadAnalyzer {
  analyze(payload: CanonicalPayload, mode: AnalysisMode): Promise<AnalyzerResult> | AnalyzerResult;
}

/* ── Context ──────────────────────────────────────────────────────────── */

export interface ContextVerificationResult {
  provided: boolean;
  verification: ContextVerification;
  evidence: EvidenceDraft[];
}

/* ── Response ─────────────────────────────────────────────────────────── */

export interface RiskAssessment {
  level: RiskLevel;
  score: number | null;
  confidence: ConfidenceLevel;
}

export type Completeness = "COMPLETE" | "PARTIAL" | "NOT_PERFORMED";

export interface AnalysisSummary {
  completeness: Completeness;
  checksPerformed: number;
  checksAvailable: number;
  checksUnavailable: number;
}

export interface UnavailableCheck {
  check: string;
  reason: string;
  impact: string;
}

export interface AnalysisResponse {
  apiVersion: "v1";
  requestId: string;
  status: AnalysisStatus;
  mode: AnalysisMode;
  payload: CanonicalPayload | null;
  risk: RiskAssessment;
  analysis: AnalysisSummary;
  context: { provided: boolean; verification: ContextVerification };
  evidence: Evidence[];
  reasons: string[];
  unavailableChecks: UnavailableCheck[];
  timestamps: { startedAt: string; completedAt: string };
}

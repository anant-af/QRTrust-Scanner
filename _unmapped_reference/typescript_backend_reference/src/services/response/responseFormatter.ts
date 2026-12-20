import { API_VERSION, type AnalysisMode, type AnalysisStatus, type ContextVerification } from "../../config/constants.js";
import type {
  AnalysisResponse,
  AnalysisSummary,
  AnalyzedEvidence,
  CanonicalPayload,
  RiskAssessment,
  UnavailableCheck
} from "../../types/domain.js";
import { toPublicEvidence } from "../evidence/evidenceService.js";

export interface FormatInput {
  requestId: string;
  status: AnalysisStatus;
  mode: AnalysisMode;
  payload: CanonicalPayload | null;
  risk: RiskAssessment;
  analysis: AnalysisSummary;
  context: { provided: boolean; verification: ContextVerification };
  evidence: readonly AnalyzedEvidence[];
  reasons: string[];
  unavailableChecks: UnavailableCheck[];
  startedAt: string;
  completedAt: string;
}

export function formatResponse({ evidence, completedAt, startedAt, ...rest }: FormatInput): AnalysisResponse {
  return {
    apiVersion: API_VERSION,
    ...rest,
    evidence: evidence.map(toPublicEvidence),
    timestamps: { startedAt, completedAt }
  };
}

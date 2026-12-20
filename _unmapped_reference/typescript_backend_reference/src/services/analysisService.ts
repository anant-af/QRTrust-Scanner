import type { AnalysisMode, QrType } from "../config/constants.js";
import type {
  AnalysisResponse,
  AnalysisSummary,
  AnalyzedEvidence,
  Completeness,
  PayloadAnalyzer,
  UnavailableCheck
} from "../types/domain.js";
import type { AnalyzeContext } from "../schemas/scanSchemas.js";
import { verifyContext } from "./context/contextVerificationService.js";
import { createEvidence, generateReasons } from "./evidence/evidenceService.js";
import type { InputResolver } from "./input/inputResolver.js";
import { evaluateRisk, UNKNOWN_RISK } from "./risk/riskEngine.js";
import { formatResponse } from "./response/responseFormatter.js";

export interface AnalysisRequest {
  requestId: string;
  payload?: string | undefined;
  imageBuffer?: Buffer | undefined;
  mode?: AnalysisMode | undefined;
  context?: AnalyzeContext | undefined;
}

export interface AnalysisService {
  analyze(request: AnalysisRequest): Promise<AnalysisResponse>;
}

export interface AnalysisServiceDeps {
  /** `Record<QrType, …>`: adding a QR type without registering an analyzer is a compile error. */
  analyzers: Readonly<Record<QrType, PayloadAnalyzer>>;
  resolveInput: InputResolver;
  defaultMode: AnalysisMode;
  clock?: () => Date;
}

const isUnavailable = (item: AnalyzedEvidence): boolean => item.status === "UNAVAILABLE";

export function createAnalysisService({
  analyzers,
  resolveInput,
  defaultMode,
  clock = () => new Date()
}: AnalysisServiceDeps): AnalysisService {
  return {
    async analyze({ requestId, payload, imageBuffer, mode, context }) {
      const startedAt = clock().toISOString();
      const effectiveMode = mode ?? defaultMode;

      const input = await resolveInput({ payload, imageBuffer });

      if (!input.resolved) {
        return formatResponse({
          requestId,
          status: input.status,
          mode: effectiveMode,
          payload: null,
          risk: { ...UNKNOWN_RISK },
          analysis: { completeness: "NOT_PERFORMED", checksPerformed: 0, checksAvailable: 0, checksUnavailable: 1 },
          context: { provided: Boolean(context), verification: "NOT_PERFORMED" },
          evidence: createEvidence([
            {
              type: "MALFORMED_PAYLOAD",
              severity: "INFO",
              status: "UNAVAILABLE",
              source: "INPUT_RESOLVER",
              finding: input.reason,
              impact: "The QR payload could not be analyzed."
            }
          ]),
          reasons: [input.reason],
          unavailableChecks: [{ check: "QR_DECODING", reason: input.status, impact: "PARTIAL_ANALYSIS" }],
          startedAt,
          completedAt: clock().toISOString()
        });
      }

      const canonical = input.payload;
      const { details, evidence: analyzerDrafts } = await analyzers[canonical.type].analyze(canonical, effectiveMode);
      const contextResult = verifyContext(context, canonical, details);

      const evidence = createEvidence([...analyzerDrafts, ...contextResult.evidence]);
      const unavailable = evidence.filter(isUnavailable);

      // One check for the payload analyzer, plus one if the caller supplied context.
      const checks = contextResult.provided ? 2 : 1;

      const analysis: AnalysisSummary = {
        completeness: completenessOf(unavailable.length, checks),
        checksPerformed: checks,
        checksAvailable: checks,
        checksUnavailable: unavailable.length
      };

      const unavailableChecks: UnavailableCheck[] = unavailable.map((item) => ({
        check: item.type,
        reason: "PROVIDER_UNAVAILABLE",
        impact: "REDUCED_CONFIDENCE"
      }));

      return formatResponse({
        requestId,
        status: "SUCCESS",
        mode: effectiveMode,
        payload: canonical,
        risk: evaluateRisk({ evidence, status: "SUCCESS", unavailableChecks: unavailable.length }),
        analysis,
        context: { provided: contextResult.provided, verification: contextResult.verification },
        evidence,
        reasons: generateReasons(evidence),
        unavailableChecks,
        startedAt,
        completedAt: clock().toISOString()
      });
    }
  };
}

function completenessOf(unavailableCount: number, checksPerformed: number): Completeness {
  if (unavailableCount === 0) return "COMPLETE";
  return checksPerformed > 0 ? "PARTIAL" : "NOT_PERFORMED";
}

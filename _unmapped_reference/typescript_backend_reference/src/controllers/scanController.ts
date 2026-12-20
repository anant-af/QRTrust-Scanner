import type { RequestHandler } from "express";
import { parseAnalyzeBody } from "../schemas/scanSchemas.js";
import type { AnalysisService } from "../services/analysisService.js";

/**
 * Express 5 forwards rejected promises from async handlers to the error middleware, so the
 * controller has no try/catch: validation errors (ZodError) are mapped centrally.
 */
export function createScanController(analysisService: AnalysisService): RequestHandler {
  return async (req, res) => {
    const input = parseAnalyzeBody(req.body, {
      isMultipart: Boolean(req.is("multipart/form-data")),
      hasFile: Boolean(req.file)
    });

    const result = await analysisService.analyze({
      requestId: req.requestId,
      payload: input.payload,
      imageBuffer: req.file?.buffer,
      mode: input.mode,
      context: input.context
    });

    res.status(200).json(result);
  };
}

import { Router, type RequestHandler } from "express";
import type { AnalysisService } from "../services/analysisService.js";
import { createScanController } from "../controllers/scanController.js";

export interface ScanRouterDeps {
  analysisService: AnalysisService;
  rateLimiter: RequestHandler;
  imageUpload: RequestHandler;
}

export function createScanRouter({ analysisService, rateLimiter, imageUpload }: ScanRouterDeps): Router {
  const router = Router();

  // Order matters: reject abusive clients *before* spending memory parsing their upload.
  router.post("/analyze", rateLimiter, imageUpload, createScanController(analysisService));

  return router;
}

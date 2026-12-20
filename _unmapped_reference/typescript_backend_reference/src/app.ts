import express, { type Express } from "express";
import helmet from "helmet";
import { API_VERSION, JSON_BODY_LIMIT } from "./config/constants.js";
import type { Env } from "./config/env.js";
import { createErrorHandler, notFoundHandler } from "./middleware/errorHandler.js";
import { createRateLimiter } from "./middleware/rateLimit.js";
import { requestIdMiddleware } from "./middleware/requestId.js";
import { createRequestLogger } from "./middleware/requestLogger.js";
import { createImageUpload } from "./middleware/upload.js";
import { createHealthRouter } from "./routes/healthRoutes.js";
import { createScanRouter } from "./routes/scanRoutes.js";
import type { AnalysisService } from "./services/analysisService.js";
import type { Logger } from "./utils/logger.js";

export interface AppDeps {
  env: Pick<Env, "apiPrefix" | "isProduction" | "maxQrImageBytes" | "rateLimit" | "trustProxy">;
  analysisService: AnalysisService;
  logger: Logger;
}

/**
 * Builds the Express app without binding a port, so tests can mount it on an ephemeral one
 * and every collaborator is injected rather than imported.
 */
export function createApp({ env, analysisService, logger }: AppDeps): Express {
  const app = express();

  app.disable("x-powered-by");
  app.set("trust proxy", env.trustProxy);

  app.use(requestIdMiddleware);
  app.use(helmet());
  app.use(createRequestLogger(logger));
  app.use(express.json({ limit: JSON_BODY_LIMIT }));

  app.get("/", (req, res) => {
    res.json({
      service: "QRTrust",
      apiVersion: API_VERSION,
      message: "QRTrust analysis backend is running.",
      requestId: req.requestId
    });
  });

  app.use(`${env.apiPrefix}/health`, createHealthRouter());
  app.use(
    `${env.apiPrefix}/scan`,
    createScanRouter({
      analysisService,
      rateLimiter: createRateLimiter(env.rateLimit),
      imageUpload: createImageUpload(env.maxQrImageBytes)
    })
  );

  app.use(notFoundHandler);
  app.use(createErrorHandler(logger, { exposeStack: !env.isProduction }));

  return app;
}

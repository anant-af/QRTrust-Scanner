import type { Env } from "./config/env.js";
import { createAnalysisService, type AnalysisService } from "./services/analysisService.js";
import { createInputResolver } from "./services/input/inputResolver.js";
import { createQrDecoder } from "./services/input/qrDecoderService.js";
import { createIntelligenceService } from "./services/intelligence/intelligenceService.js";
import {
  internalThreatProvider,
  mockReputationProvider,
  mockThreatIntelProvider
} from "./services/intelligence/providers/demoProviders.js";
import { createTextAnalyzer } from "./services/text/textAnalyzer.js";
import { createUpiAnalyzer } from "./services/upi/upiAnalyzer.js";
import { createRedirectTracer } from "./services/url/redirectService.js";
import { createUrlAnalyzer } from "./services/url/urlService.js";
import type { Logger } from "./utils/logger.js";

export interface Container {
  analysisService: AnalysisService;
  /** Releases pooled resources (HTTP agent sockets). Call once during graceful shutdown. */
  shutdown(): Promise<void>;
}

/**
 * Composition root: the only place that knows which concrete implementations are used.
 * Swapping a mock provider for Google Safe Browsing / VirusTotal / a MongoDB-backed blacklist
 * is a change to the `providers` array below and nothing else.
 */
export function createContainer(env: Env, logger: Logger): Container {
  const redirects = createRedirectTracer({
    enabled: env.redirect.enabled,
    maxHops: env.redirect.maxHops,
    hopTimeoutMs: env.redirect.hopTimeoutMs,
    totalTimeoutMs: env.redirect.totalTimeoutMs,
    allowedPorts: env.redirect.allowedPorts,
    allowPrivateAddresses: env.redirect.allowPrivateAddresses
  });

  const intelligence = createIntelligenceService({
    providers: [mockReputationProvider, mockThreatIntelProvider, internalThreatProvider],
    timeoutMs: env.intelligenceTimeoutMs,
    logger
  });

  const decoder = createQrDecoder({
    maxInputPixels: env.qr.maxInputPixels,
    maxDimension: env.qr.maxDimension,
    timeoutMs: env.qr.decodeTimeoutMs,
    concurrency: env.qr.decodeConcurrency,
    maxQueued: env.qr.decodeMaxQueued
  });

  const analysisService = createAnalysisService({
    analyzers: {
      URL: createUrlAnalyzer({ intelligence, redirects }),
      UPI: createUpiAnalyzer({ intelligence }),
      TEXT: createTextAnalyzer()
    },
    resolveInput: createInputResolver(decoder),
    defaultMode: env.defaultAnalysisMode
  });

  return { analysisService, shutdown: () => redirects.close() };
}

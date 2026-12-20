import type { RequestHandler } from "express";
import type { Logger } from "../utils/logger.js";

/** One access-log line per request. Logs the path only: query strings may carry payloads. */
export function createRequestLogger(logger: Logger): RequestHandler {
  return (req, res, next) => {
    const startedAt = process.hrtime.bigint();

    res.on("finish", () => {
      logger.info("request completed", {
        requestId: req.requestId,
        method: req.method,
        path: req.path,
        status: res.statusCode,
        durationMs: Number((process.hrtime.bigint() - startedAt) / 1_000_000n)
      });
    });

    next();
  };
}

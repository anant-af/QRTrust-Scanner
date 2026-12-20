import type { ErrorRequestHandler, RequestHandler } from "express";
import multer from "multer";
import { z } from "zod";
import { API_VERSION } from "../config/constants.js";
import { AppError } from "../utils/errors.js";
import type { Logger } from "../utils/logger.js";

interface ErrorBody {
  code: string;
  message: string;
  details?: unknown;
}

interface HttpErrorLike {
  type?: unknown;
  status?: unknown;
  statusCode?: unknown;
}

const INTERNAL: ErrorBody = { code: "INTERNAL_ERROR", message: "Unexpected backend error." };

/**
 * Maps any thrown value to a safe `{ status, body }`. Only errors we recognise are described
 * to the client; anything else becomes an opaque 500 so internals never leak.
 */
function toHttpError(error: unknown): { status: number; body: ErrorBody } {
  if (error instanceof AppError) {
    return {
      status: error.statusCode,
      body: {
        code: error.code,
        message: error.message,
        ...(error.details !== undefined ? { details: error.details } : {})
      }
    };
  }

  if (error instanceof z.ZodError) {
    return {
      status: 400,
      body: { code: "VALIDATION_ERROR", message: "Request validation failed.", details: error.issues }
    };
  }

  if (error instanceof multer.MulterError) {
    const tooLarge = error.code === "LIMIT_FILE_SIZE";
    return {
      status: tooLarge ? 413 : 400,
      body: {
        code: tooLarge ? "FILE_TOO_LARGE" : "INVALID_REQUEST",
        message: tooLarge ? "QR image exceeds the allowed size." : error.message
      }
    };
  }

  // body-parser (express.json) failures carry an http-errors shape.
  const http = (typeof error === "object" && error !== null ? error : {}) as HttpErrorLike;
  if (http.type === "entity.too.large") {
    return { status: 413, body: { code: "PAYLOAD_TOO_LARGE", message: "Request body is too large." } };
  }
  if (http.type === "entity.parse.failed") {
    return { status: 400, body: { code: "INVALID_JSON", message: "Request body is not valid JSON." } };
  }
  const status = Number(http.status ?? http.statusCode);
  if (Number.isInteger(status) && status >= 400 && status < 500) {
    return { status, body: { code: "INVALID_REQUEST", message: "The request could not be processed." } };
  }

  return { status: 500, body: INTERNAL };
}

export function createErrorHandler(logger: Logger, { exposeStack }: { exposeStack: boolean }): ErrorRequestHandler {
  return (error, req, res, next) => {
    if (res.headersSent) {
      next(error);
      return;
    }

    const { status, body } = toHttpError(error);

    if (status >= 500) {
      logger.error(error instanceof Error ? error.message : String(error), {
        requestId: req.requestId,
        ...(exposeStack && error instanceof Error ? { stack: error.stack } : {})
      });
    }

    res.status(status).json({ apiVersion: API_VERSION, error: body, requestId: req.requestId });
  };
}

export const notFoundHandler: RequestHandler = (req, res) => {
  res.status(404).json({
    apiVersion: API_VERSION,
    error: { code: "NOT_FOUND", message: "The requested endpoint does not exist." },
    requestId: req.requestId
  });
};

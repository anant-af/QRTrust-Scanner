import type { RequestHandler } from "express";
import { rateLimit } from "express-rate-limit";
import { errors } from "../utils/errors.js";

export interface RateLimitOptions {
  max: number;
  windowMs: number;
}

/** `max: 0` disables the limiter (for deployments that enforce it at the gateway). */
export function createRateLimiter({ max, windowMs }: RateLimitOptions): RequestHandler {
  if (max === 0) return (_req, _res, next) => next();

  return rateLimit({
    windowMs,
    limit: max,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    handler: (_req, _res, next) => next(errors.rateLimited())
  });
}

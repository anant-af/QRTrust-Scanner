import { randomUUID } from "node:crypto";
import type { RequestHandler } from "express";

/** Callers may supply their own correlation id, but only in a safe, bounded shape. */
const SAFE_REQUEST_ID = /^[A-Za-z0-9._-]{1,64}$/;

export const requestIdMiddleware: RequestHandler = (req, res, next) => {
  const incoming = req.header("x-request-id")?.trim();
  const requestId = incoming && SAFE_REQUEST_ID.test(incoming) ? incoming : randomUUID();

  req.requestId = requestId;
  res.setHeader("x-request-id", requestId);
  next();
};

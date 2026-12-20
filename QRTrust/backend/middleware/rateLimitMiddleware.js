'use strict';

/**
 * Rate limiters — centralised module for all per-route / per-group limits.
 *
 * ── Deployment caveat ─────────────────────────────────────────────────────────
 * All limiters use express-rate-limit's default in-memory store.
 *
 *   ⚠  IN-MEMORY ONLY — NOT DISTRIBUTED
 *   This is SUITABLE for the hackathon MVP / local single-process deployment.
 *   It is NOT suitable for:
 *     - Multi-process deployments (PM2 cluster, multiple Node workers)
 *     - Horizontally scaled deployments (multiple server instances)
 *   In those environments each process maintains its own counter, so the
 *   effective per-IP limit becomes N × limit (where N = process count).
 *   A distributed store (Redis + rate-limit-redis, or similar) would be
 *   required for production-grade distributed rate limiting.
 *   Do NOT introduce Redis unless explicitly approved.
 *
 * ── Rate-limit windows ────────────────────────────────────────────────────────
 *
 *  ADMIN LOGIN           10 req / 15 min  (already in authRoutes.js — re-exported here for clarity)
 *  SCAN ANALYZE          30 req / 1 min   (public, expensive URL analysis)
 *  REPORT SUBMIT        20 req / 1 min   (public, anonymous)
 *  SENSITIVE ADMIN OPS  60 req / 1 min   (threat CRUD, report review — authenticated, lower than scan)
 *  GENERAL ADMIN        120 req / 1 min  (read-only admin queries, audit log)
 *
 * The global /api limiter in app.js (default 120 req/min) provides a
 * catch-all backstop for any route not covered by a specific limiter.
 */

const rateLimit = require('express-rate-limit');

// ── Shared 429 response shape ─────────────────────────────────────────────────

function rl429(message) {
  return {
    error: {
      code:    'RATE_LIMITED',
      message,
    },
  };
}

// ── Login ─────────────────────────────────────────────────────────────────────
// 10 attempts per 15-minute window per IP.
// Stricter to protect bcrypt cost from being weaponised as a DoS vector.
const loginRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max:      10,
  standardHeaders: true,
  legacyHeaders:   false,
  message: rl429('Too many login attempts. Please try again later.'),
});

// ── Public scan endpoint ──────────────────────────────────────────────────────
// 30 requests per minute per IP.
// URL analysis involves DNS lookups, HTTPS fetches, and (optionally) LLM calls —
// each is expensive. This limit prevents the public endpoint from being used as
// a proxy for mass URL fetching.
const scanRateLimit = rateLimit({
  windowMs: 60 * 1000,
  max:      30,
  standardHeaders: true,
  legacyHeaders:   false,
  message: rl429('Scan rate limit exceeded. Please slow down.'),
});

// ── Public scan read ──────────────────────────────────────────────────────────
// 60 requests per minute per IP. Makes enumerating scan ids expensive.
const scanReadRateLimit = rateLimit({
  windowMs: 60 * 1000,
  max:      60,
  standardHeaders: true,
  legacyHeaders:   false,
  message: rl429('Too many requests. Please slow down.'),
});

// ── Anonymous report submission ───────────────────────────────────────────────
// 20 requests per minute per IP.
// Lower than the global limit because each creates a DB document.
const reportSubmitRateLimit = rateLimit({
  windowMs: 60 * 1000,
  max:      20,
  standardHeaders: true,
  legacyHeaders:   false,
  message: rl429('Too many reports submitted. Please try again later.'),
});

// ── Sensitive admin mutations ──────────────────────────────────────────────────
// 60 requests per minute per IP.
// Covers threat CRUD (upsert / update / disable) and report review.
// Lower cap than read-only routes to limit bulk-mutation throughput.
const adminMutationRateLimit = rateLimit({
  windowMs: 60 * 1000,
  max:      60,
  standardHeaders: true,
  legacyHeaders:   false,
  message: rl429('Admin operation rate limit exceeded. Please slow down.'),
});

// ── General admin reads ────────────────────────────────────────────────────────
// 120 requests per minute per IP.
// Read-only admin queries (list threats, list reports, audit log).
const adminReadRateLimit = rateLimit({
  windowMs: 60 * 1000,
  max:      120,
  standardHeaders: true,
  legacyHeaders:   false,
  message: rl429('Admin read rate limit exceeded. Please slow down.'),
});

module.exports = {
  loginRateLimit,
  scanRateLimit,
  scanReadRateLimit,
  reportSubmitRateLimit,
  adminMutationRateLimit,
  adminReadRateLimit,
};

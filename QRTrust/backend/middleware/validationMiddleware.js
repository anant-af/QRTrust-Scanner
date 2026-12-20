'use strict';

/**
 * Per-route body-size limiters.
 *
 * There is NO global JSON parser in app.js (a global parser would pre-empt
 * these limits). Each route that accepts a body mounts exactly one of the
 * parsers below, sized to the minimum necessary for that route's payload.
 *
 * Approved limits (from Task 12 spec and LIMITS constants):
 *
 *   scan payload                  8 KB   (LIMITS.SCAN_PAYLOAD_BYTES)
 *   threat indicator upsert/patch 2 KB   (LIMITS.THREAT_INDICATOR_MAX_CHARS)
 *   threat description field      1 KB   (LIMITS.THREAT_DESCRIPTION_MAX_CHARS) — enforced by schema
 *   report submission             2 KB   (LIMITS.REPORT_DESCRIPTION_MAX_CHARS)
 *   report review (status only)   512 B  (tiny — only { status: "..." })
 *   auth login                    512 B  (only { adminId, password })
 *   audit / read-only             0 B    (no body — GET only)
 *
 * Network limits for URL inspection (applied by the URL inspector service, not Express):
 *   response headers              16 KB
 *   decompressed body             50 KB
 *   per-hop inactivity timeout    3 000 ms
 *   maximum redirects             7
 *
 * These are documented here as the single authoritative reference for the
 * URL inspector (Task 8) to import.
 */

const express = require('express');

// ── Per-route JSON body parsers ───────────────────────────────────────────────

/** 8 KB: scan payload (QR code content — untrusted, strictly bounded). */
const scanBody = express.json({ limit: '8kb' });

/** 2 KB: threat indicator create / upsert — indicator value + metadata. */
const threatBody = express.json({ limit: '2kb' });

/** 2 KB: anonymous report submission — reason + description. */
const reportBody = express.json({ limit: '2kb' });

/** 512 B: report review — only { status: "..." }. */
const reportReviewBody = express.json({ limit: '512b' });

/** 512 B: admin login — only { adminId, password }. */
const loginBody = express.json({ limit: '512b' });

/** 2 KB: general admin mutation bodies (audit queries, etc.) */
const adminMutationBody = express.json({ limit: '2kb' });

// ── Network limits for URL inspection ────────────────────────────────────────
// Used by the URL inspector service (Task 8).
// Documented here as the single source of truth.

const NETWORK_LIMITS = Object.freeze({
  /** Maximum size of response headers before the connection is dropped. */
  MAX_RESPONSE_HEADERS_BYTES: 16 * 1024,   // 16 KB

  /** Maximum decompressed response body size to read (abort beyond this). */
  MAX_RESPONSE_BODY_BYTES: 50 * 1024,       // 50 KB

  /** Per-hop inactivity timeout in milliseconds (socket idle, not total). */
  HOP_INACTIVITY_TIMEOUT_MS: 3000,          // 3 s

  /** Maximum number of HTTP redirects to follow before raising an error. */
  MAX_REDIRECTS: 7,

  /**
   * Hard wall-clock cap per hop. The inactivity timeout alone does not stop a
   * server that trickles one byte every 2.9 s (slow-loris style).
   */
  HOP_TOTAL_TIMEOUT_MS: 8000,

  /** Hard wall-clock cap for the whole inspection (all hops + DNS). */
  TOTAL_TIMEOUT_MS: 20000,

  /** Cap on RAW (still compressed) bytes read from a hop. */
  MAX_RAW_BODY_BYTES: 64 * 1024,

  /** Cap on the length of a Location header we are willing to follow. */
  MAX_LOCATION_BYTES: 8 * 1024,

  /** Only these destination ports are ever connected to. */
  ALLOWED_PORTS: Object.freeze({ 'http:': 80, 'https:': 443 }),
});

module.exports = {
  scanBody,
  threatBody,
  reportBody,
  reportReviewBody,
  loginBody,
  adminMutationBody,
  NETWORK_LIMITS,
};

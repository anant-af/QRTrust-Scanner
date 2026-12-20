'use strict';

/**
 * Indicator canonicalization — converts raw indicator strings into the
 * normalized form required before any DB lookup or write.
 *
 * Rules per type:
 *
 *   DOMAIN — lowercase, remove trailing dot, no path/scheme.
 *   URL    — security-oriented normalization: lowercase scheme+host, remove
 *            query/fragment/credentials, normalize path (resolve . and ..).
 *            Never persists arbitrary query strings or fragments.
 *   UPI    — lowercase only (delegates to upiParser canonical form).
 *            Meaningful VPA structure (localpart, handle) preserved exactly.
 *   PATTERN— case-fold only (trim + lowercase).
 *            Similar patterns are NOT automatically duplicates;
 *            only exact case-folded duplicates match.
 *
 * Returns { ok: true, canonical } or { ok: false, reason }.
 */

const { isCanonicalDomain, isUrlWithoutSensitiveParts } = require('../models/validators');
const { parseUpi } = require('./upiService');

// ── DOMAIN ────────────────────────────────────────────────────────────────────

/**
 * Canonicalize a DOMAIN indicator.
 *
 * Accepts:
 *   - Plain hostname (e.g. "Evil.Example.COM")
 *   - Hostname with trailing dot  (e.g. "evil.example.com.")
 *   - Unicode (IDN) labels are converted to their ASCII/punycode form, the
 *     same form the WHATWG URL parser produces for URL hosts, so a stored
 *     DOMAIN indicator can match a host extracted from a scanned URL.
 *
 * Rejects anything containing a scheme, path, port, credentials, or whitespace.
 */
function canonicalizeDomain(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return { ok: false, reason: 'Domain must be a non-empty string' };
  }

  let s = raw.trim().toLowerCase();

  // Remove a single trailing dot (FQDN notation).
  if (s.endsWith('.')) s = s.slice(0, -1);

  // Reject anything that looks like it contains a scheme, path, port or auth.
  if (/[/:?#@\\]/.test(s)) {
    return { ok: false, reason: 'Domain must not contain scheme, path, port, query, fragment or credentials' };
  }
  if (/\s/.test(s)) {
    return { ok: false, reason: 'Domain must not contain whitespace' };
  }
  if (s.length === 0 || s.startsWith('.') || s.endsWith('.')) {
    return { ok: false, reason: 'Domain must not be empty or have leading/trailing dots after normalization' };
  }

  // IDNA: Unicode -> ASCII (punycode). Empty result = not a valid hostname.
  const ascii = require('node:url').domainToASCII(s);
  if (!ascii) {
    return { ok: false, reason: 'Domain is not a valid hostname' };
  }
  s = ascii;

  // Reject empty labels ("a..com").
  if (s.split('.').some((label) => label.length === 0)) {
    return { ok: false, reason: 'Domain must not contain empty labels' };
  }

  // Validate against the model's canonical-domain rule.
  if (!isCanonicalDomain(s)) {
    return { ok: false, reason: `"${s}" is not a valid canonical domain` };
  }

  return { ok: true, canonical: s };
}

// ── URL ───────────────────────────────────────────────────────────────────────

/**
 * Canonicalize a URL indicator.
 *
 * Security-oriented normalization:
 *  1. Lowercase scheme and host.
 *  2. Remove credentials (user:pass@).
 *  3. Remove query string and fragment entirely — never persist them.
 *  4. Normalize path (resolve . and .. segments, collapse multiple slashes).
 *  5. Remove default ports (80 for http, 443 for https).
 *  6. Keep the result as origin + path only.
 *
 * Rejects: non-http(s) schemes, URLs that parse-fail.
 */
function canonicalizeUrl(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return { ok: false, reason: 'URL must be a non-empty string' };
  }

  const trimmed = raw.trim();

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (_) {
    return { ok: false, reason: 'URL is not parseable' };
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { ok: false, reason: 'URL scheme must be http or https' };
  }

  // Lowercase scheme and host.
  const scheme = parsed.protocol.toLowerCase();    // e.g. 'https:'
  const host   = parsed.hostname.toLowerCase();    // strips port
  const defaultPort = scheme === 'https:' ? 443 : 80;
  const port = parsed.port ? parseInt(parsed.port, 10) : defaultPort;

  // Normalize path: URL constructor already resolves . / .. ; collapse //+.
  let pathname = parsed.pathname.replace(/\/\/+/g, '/') || '/';
  // Remove trailing slash unless root.
  if (pathname !== '/' && pathname.endsWith('/')) pathname = pathname.replace(/\/+$/, '');

  // Reconstruct — no credentials, no query, no fragment.
  const portStr = port !== defaultPort ? `:${port}` : '';
  const canonical = `${scheme}//${host}${portStr}${pathname}`;

  // Validate against the model's URL rule (no query, no fragment, no credentials).
  if (!isUrlWithoutSensitiveParts(canonical)) {
    return { ok: false, reason: `Canonicalized URL "${canonical}" failed model validation` };
  }

  return { ok: true, canonical };
}

// ── UPI ───────────────────────────────────────────────────────────────────────

/**
 * Canonicalize a UPI indicator.
 *
 * Delegates to the existing UPI parser for full validation + lowercase
 * canonical form. Meaningful VPA structure is preserved exactly.
 */
function canonicalizeUpi(raw) {
  const result = parseUpi(raw);
  if (!result.valid) {
    return { ok: false, reason: result.invalidReason || 'Invalid UPI VPA' };
  }
  return { ok: true, canonical: result.canonical };
}

// ── PATTERN ───────────────────────────────────────────────────────────────────

/**
 * Canonicalize a PATTERN indicator.
 *
 * Rule: trim + lowercase. Similar patterns are NOT automatically duplicates;
 * only exact case-folded strings collide on the (indicator, indicatorType) index.
 */
function canonicalizePattern(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return { ok: false, reason: 'Pattern must be a non-empty string' };
  }
  const canonical = raw.trim().toLowerCase();
  return { ok: true, canonical };
}

// ── Dispatcher ────────────────────────────────────────────────────────────────

/**
 * Canonicalize an indicator by type.
 *
 * @param {string} indicatorType - 'DOMAIN' | 'URL' | 'UPI' | 'PATTERN'
 * @param {string} raw           - raw indicator string
 * @returns {{ ok: boolean, canonical?: string, reason?: string }}
 */
function canonicalizeIndicator(indicatorType, raw) {
  switch (indicatorType) {
    case 'DOMAIN':  return canonicalizeDomain(raw);
    case 'URL':     return canonicalizeUrl(raw);
    case 'UPI':     return canonicalizeUpi(raw);
    case 'PATTERN': return canonicalizePattern(raw);
    default:
      return { ok: false, reason: `Unknown indicator type: ${indicatorType}` };
  }
}

module.exports = {
  canonicalizeIndicator,
  canonicalizeDomain,
  canonicalizeUrl,
  canonicalizeUpi,
  canonicalizePattern,
};

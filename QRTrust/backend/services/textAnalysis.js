'use strict';

/**
 * Text Analysis Service — payload validation, size limits, pattern detection,
 * safe normalization, and evidence generation.
 *
 * TEXT payloads are free-form strings from QR codes that are not URLs or UPI
 * VPAs. They may be contact cards (vCard), SMS deep-links, geo URIs, plain
 * text, or malicious encoded content.
 *
 * This service:
 *  1. Validates and enforces the approved payload size limit.
 *  2. Normalises safely (line endings, NUL-byte stripping) without losing data.
 *  3. Detects suspicious patterns and generates evidence.
 *  4. Never accepts or returns client-provided evidence or risk labels.
 *
 * Evidence source: PAYLOAD_VALIDATOR
 * Evidence type:   PAYLOAD_VALIDATION
 */

const { LIMITS } = require('../models/constants');

// ── Size constraint ────────────────────────────────────────────────────────────
// Approved scan payload limit (8 KB). TEXT payloads live inside the QR payload
// which is bounded at this limit at the API layer too.
const MAX_BYTES = LIMITS.SCAN_PAYLOAD_BYTES; // 8192

// ── Suspicious pattern registry ────────────────────────────────────────────────
// Ordered by severity (CRITICAL first). First-match per category wins so we
// don't produce redundant overlapping evidence for the same text chunk.

const SUSPICIOUS_PATTERNS = [
  // ── Script / injection ───────────────────────────────────────────────────
  {
    id: 'SCRIPT_TAG',
    re: /<script[\s>]/i,
    severity: 'CRITICAL',
    finding: 'Script tag detected in TEXT payload',
    details: 'Payload contains an HTML <script> tag. Possible XSS or payload injection attempt.',
  },
  {
    id: 'JS_URL',
    re: /javascript\s*:/i,
    severity: 'CRITICAL',
    finding: 'javascript: URI scheme detected',
    details: 'Payload contains "javascript:" which can execute code when rendered as a link.',
  },
  {
    id: 'DATA_URL',
    re: /data:\s*[a-z]+\/[a-z]/i,
    severity: 'HIGH',
    finding: 'data: URI detected',
    details: 'Payload contains a data: URI which may embed executable or binary content.',
  },
  {
    id: 'VBSCRIPT',
    re: /vbscript\s*:/i,
    severity: 'CRITICAL',
    finding: 'vbscript: URI scheme detected',
    details: 'Payload contains "vbscript:" which executes VBScript in legacy browsers.',
  },

  // ── Encoded payloads ─────────────────────────────────────────────────────
  {
    id: 'BASE64_EMBEDDED',
    // Long base64 block (>=60 chars) inside non-base64 content — suspicious in QR text.
    re: /[A-Za-z0-9+/]{60,}={0,2}/,
    severity: 'MEDIUM',
    finding: 'Large base64-like block detected in TEXT payload',
    details: 'Payload contains a long base64-encoded segment. May be an obfuscated payload.',
  },
  {
    id: 'HEX_ENCODED',
    // Long hex run (>=32 hex chars with no separators)
    re: /(?:0x)?[0-9a-fA-F]{32,}/,
    severity: 'MEDIUM',
    finding: 'Long hexadecimal sequence detected',
    details: 'Payload contains a long hex-encoded segment. May be an obfuscated payload.',
  },
  {
    id: 'PERCENT_ENCODED',
    // Dense percent-encoding (≥3 consecutive %xx sequences)
    re: /(%[0-9a-fA-F]{2}){3,}/,
    severity: 'MEDIUM',
    finding: 'Dense percent-encoding detected',
    details: 'Payload contains multiple consecutive percent-encoded characters. Possible obfuscation.',
  },

  // ── Social engineering ───────────────────────────────────────────────────
  {
    id: 'PHISHING_LURE_FINANCIAL',
    re: /(?:win(?:ner)?|won|prize|reward|claim|cashback|refund|lucky\s*draw)/i,
    severity: 'HIGH',
    finding: 'Financial lure language detected',
    details: 'Payload contains words commonly used in phishing and scam QR codes.',
  },
  {
    id: 'URGENCY_LANGUAGE',
    re: /(?:act\s+now|limited\s+time|expire[sd]?|urgent|immediately|deadline\s+today)/i,
    severity: 'MEDIUM',
    finding: 'Urgency/pressure language detected',
    details: 'Payload uses urgency language associated with social engineering attacks.',
  },
  {
    id: 'CREDENTIAL_HARVEST',
    re: /(?:enter\s+(?:your\s+)?(?:pin|otp|password|aadhar|pan|cvv)|verify\s+(?:your\s+)?(?:account|identity|otp))/i,
    severity: 'HIGH',
    finding: 'Credential harvesting language detected',
    details: 'Payload requests sensitive credential entry — classic phishing pattern.',
  },

  // ── Embedded URLs / deep-links ───────────────────────────────────────────
  {
    id: 'EMBEDDED_HTTP_URL',
    re: /https?:\/\/[^\s]{10,}/i,
    severity: 'LOW',
    finding: 'Embedded HTTP/HTTPS URL detected in TEXT payload',
    details: 'A URL was found inside a TEXT payload. Consider analyzing the URL separately.',
  },
  {
    id: 'EMBEDDED_UPI',
    re: /[a-z0-9._-]+@[a-z0-9.]+/i,
    severity: 'INFO',
    finding: 'Possible UPI VPA embedded in TEXT payload',
    details: 'Pattern resembling a UPI VPA found. Consider analyzing as UPI payload.',
  },

  // ── Sensitive data exposure ──────────────────────────────────────────────
  {
    id: 'AADHAAR_PATTERN',
    // 12-digit number with optional spaces/dashes (Aadhaar format)
    re: /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/,
    severity: 'HIGH',
    finding: 'Possible Aadhaar number pattern detected',
    details: 'Payload contains a 12-digit pattern matching the Aadhaar number format. Sensitive PII exposure risk.',
  },
  {
    id: 'PAN_PATTERN',
    // PAN: 5 alpha + 4 digit + 1 alpha
    re: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/,
    severity: 'HIGH',
    finding: 'Possible PAN card number detected',
    details: 'Payload contains a pattern matching the Indian PAN card format. Sensitive PII exposure risk.',
  },
  {
    id: 'BANK_ACCOUNT_HINT',
    re: /(?:account\s*(?:no|number|num)\.?\s*:?\s*\d{8,18})/i,
    severity: 'MEDIUM',
    finding: 'Possible bank account number pattern detected',
    details: 'Payload contains a pattern resembling a bank account number.',
  },
];

// ── NUL-byte and control-character detection ───────────────────────────────────
const NUL_RE   = /\x00/;
const CTRL_RE  = /[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]/; // controls except \t \n \r

// ── Exported result type ───────────────────────────────────────────────────────

/**
 * @typedef {Object} TextAnalysisResult
 * @property {boolean} valid
 * @property {string|null} normalized    - safe normalized text, or null if invalid
 * @property {Evidence[]} evidence
 * @property {string|null} invalidReason
 */

// ── Public API ─────────────────────────────────────────────────────────────────

/**
 * Validate, normalize, and analyse a raw TEXT payload string.
 *
 * @param {string} raw
 * @returns {TextAnalysisResult}
 */
function analyzeText(raw) {
  // ── 1. Type guard ─────────────────────────────────────────────────────────
  if (typeof raw !== 'string') {
    return _invalid('Input must be a string', []);
  }

  if (raw.length === 0) {
    return _invalid('TEXT payload is empty', []);
  }

  // ── 2. Byte-size enforcement ───────────────────────────────────────────────
  const byteLen = Buffer.byteLength(raw, 'utf8');
  if (byteLen > MAX_BYTES) {
    return _invalid(`TEXT payload exceeds ${MAX_BYTES} byte limit`, [
      _evidence('PAYLOAD_VALIDATION', 'PAYLOAD_VALIDATOR',
        'TEXT payload exceeds approved size limit', 'HIGH',
        `Payload is ${byteLen} bytes; maximum is ${MAX_BYTES} bytes`),
    ]);
  }

  const evidence = [];

  // ── 3. Binary / control-character detection ───────────────────────────────
  if (NUL_RE.test(raw)) {
    evidence.push(_evidence('PAYLOAD_VALIDATION', 'PAYLOAD_VALIDATOR',
      'NUL byte detected in TEXT payload', 'HIGH',
      'NUL bytes are not valid in text content and may indicate binary payload injection.'));
  }
  if (CTRL_RE.test(raw)) {
    evidence.push(_evidence('PAYLOAD_VALIDATION', 'PAYLOAD_VALIDATOR',
      'Non-printable control characters detected', 'MEDIUM',
      'Payload contains control characters (other than tab/newline/CR) which are unusual in QR text content.'));
  }

  // ── 4. Safe normalization ─────────────────────────────────────────────────
  // Strip NUL bytes (not valid in text), normalize CRLF → LF, CR → LF.
  // No other content changes — do not trim, do not case-fold, do not collapse whitespace.
  let normalized = raw
    .replace(/\x00/g, '')         // remove NUL bytes
    .replace(/\r\n/g, '\n')       // CRLF → LF
    .replace(/\r/g, '\n');        // bare CR → LF

  // ── 5. Suspicious pattern detection ──────────────────────────────────────
  // Run all patterns against the normalized text; collect all matching evidence.
  // Limit total evidence items to EVIDENCE_MAX_ENTRIES.
  for (const pat of SUSPICIOUS_PATTERNS) {
    if (evidence.length >= 20) break; // LIMITS.EVIDENCE_MAX_ENTRIES
    if (pat.re.test(normalized)) {
      evidence.push(_evidence('PAYLOAD_VALIDATION', 'PAYLOAD_VALIDATOR',
        pat.finding, pat.severity, pat.details));
    }
  }

  // ── 6. Informational size note ────────────────────────────────────────────
  if (evidence.length === 0) {
    // Completely clean payload — emit INFO evidence so the evidence array is
    // never empty (downstream can always inspect what ran).
    evidence.push(_evidence('PAYLOAD_VALIDATION', 'PAYLOAD_VALIDATOR',
      'TEXT payload passed all pattern checks', 'INFO', null));
  }

  return {
    valid: true,
    normalized,
    evidence,
    invalidReason: null,
  };
}

// ── Helpers ────────────────────────────────────────────────────────────────────

function _invalid(reason, evidence) {
  return { valid: false, normalized: null, evidence, invalidReason: reason };
}

function _evidence(type, source, finding, severity, details) {
  const item = {
    type,
    source,
    indicatorId: null,
    finding: finding.slice(0, 500),  // LIMITS.EVIDENCE_FINDING_MAX_CHARS
    severity,
  };
  if (details != null) {
    item.details = details.slice(0, 2048); // LIMITS.EVIDENCE_DETAILS_MAX_CHARS
  }
  return item;
}

module.exports = { analyzeText };

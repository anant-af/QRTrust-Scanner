'use strict';

/**
 * UPI Parser — syntax validation, canonicalization, and evidence generation.
 *
 * UPI (Unified Payments Interface) VPA format:
 *   localpart@handle
 *
 * Official NPCI / UPI spec rules used here:
 *   - localpart:  1–256 chars, alphanumeric + . _ - (no leading/trailing dot/hyphen/underscore)
 *   - handle:     1–64 chars, alphanumeric + . (registered PSP handle), no leading/trailing dot
 *   - Single @ separator, nothing before or after the full VPA
 *   - Case-insensitive; canonical form is all-lowercase
 *
 * Evidence source for this service: UPI_PARSER
 * Evidence type for structural issues: UPI_VALIDATION
 * Evidence type for threat-indicator hits: THREAT_INDICATOR
 */

const LIMITS = require('../models/constants').LIMITS;

// ── Regex constants ────────────────────────────────────────────────────────────

// Localpart: alphanum + . _ -  (no leading/trailing special, no consecutive dots)
const LP_CHAR = '[a-z0-9._-]';
const LP_INNER = '[a-z0-9]'; // must start AND end with alphanum in canonical form
// Allow 1-char localparts (single alphanum) or multi-char (start + middle* + end)
const LOCALPART_RE = /^[a-z0-9]([a-z0-9._-]{0,254}[a-z0-9])?$/;

// Handle: alphanum + dots (PSP domain), no leading/trailing dot, 1–64 chars
const HANDLE_RE = /^[a-z0-9]([a-z0-9.]{0,62}[a-z0-9])?$/;

// Maximum lengths
const MAX_LOCALPART = 256;
const MAX_HANDLE = 64;
const MAX_VPA = MAX_LOCALPART + 1 + MAX_HANDLE; // 321

// ── Known suspicious UPI patterns ─────────────────────────────────────────────
// These are heuristic checks; the threat-indicator DB lookup happens in the
// risk engine (later task). These patterns flag structurally suspicious VPAs.

/**
 * Handles known to be used in high-volume UPI fraud (source: public NPCI
 * advisories and RBI alerts). Kept minimal and clearly documented.
 */
/**
 * Evidence objects produced by the handle heuristic (6a). The evidence is kept
 * and shown to the user unchanged, but callers can ask whether a finding is
 * only the handle heuristic: many of these handles are real, very common PSP
 * handles (e.g. @ybl = PhonePe), so on its own it must not turn an otherwise
 * clean payment QR into a risk score.
 */
const HANDLE_HEURISTIC_EVIDENCE = new WeakSet();
function isHandleHeuristic(evidenceItem) {
  return !!evidenceItem && HANDLE_HEURISTIC_EVIDENCE.has(evidenceItem);
}

const SUSPICIOUS_HANDLES = new Set([
  'ybl',    // Yes Bank — commonly spoofed
  'paytm',  // Paytm — commonly spoofed; legitimate but often faked
  'upi',    // Generic "upi" handle used in scam VPAs
  'npci',   // NPCI itself never issues VPAs to public
  'rbi',    // RBI never issues UPI VPAs
  'sbi',    // Spoofed bank handle
  'icici',  // Spoofed bank handle
  'hdfc',   // Spoofed bank handle
  'axis',   // Spoofed bank handle
  'pnb',    // Spoofed bank handle
  'gov',    // Government impersonation
  'govt',   // Government impersonation
  'pm',     // PM-scheme impersonation
]);

/** Localpart patterns used in scam/impersonation VPAs. */
const SUSPICIOUS_LOCALPART_PATTERNS = [
  { re: /pm(kisan|svanidhi|awas|garib|ujjwala)/i, label: 'government-scheme impersonation' },
  { re: /refund|cashback|reward|prize|winner|lucky/i, label: 'reward/refund lure' },
  { re: /\d{9,}/,                                    label: 'excessive digit sequence (>= 9 digits)' },
  { re: /support|helpdesk|care|customer/i,           label: 'support impersonation' },
  { re: /bank.*admin|admin.*bank/i,                  label: 'bank admin impersonation' },
];

// ── Exported parse result type ─────────────────────────────────────────────────

/**
 * @typedef {Object} UpiParseResult
 * @property {boolean} valid            - false if the VPA is syntactically malformed
 * @property {string|null} canonical    - lowercase canonical VPA, or null if invalid
 * @property {string|null} localpart    - localpart component, or null if invalid
 * @property {string|null} handle       - handle component, or null if invalid
 * @property {Evidence[]} evidence      - server-generated evidence items
 * @property {string|null} invalidReason - human-readable reason when valid===false
 */

// ── Public API ─────────────────────────────────────────────────────────────────

/**
 * Validate, canonicalize, and analyse a raw UPI VPA string.
 *
 * @param {string} raw - the raw UPI string from the QR payload
 * @returns {UpiParseResult}
 */
function parseUpi(raw) {
  // ── 1. Type / size guard ───────────────────────────────────────────────────
  if (typeof raw !== 'string') {
    return _invalid('Input must be a string', []);
  }

  // Strip ONLY outer whitespace — UPI VPAs must not contain internal spaces.
  const trimmed = raw.trim();

  if (trimmed.length === 0) {
    return _invalid('UPI VPA is empty', []);
  }

  if (trimmed.length > MAX_VPA) {
    return _invalid(`UPI VPA exceeds maximum length of ${MAX_VPA} characters`, [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI VPA length exceeds limit', 'HIGH',
        `Received ${trimmed.length} characters; max is ${MAX_VPA}`),
    ]);
  }

  // Internal whitespace is illegal.
  if (/\s/.test(trimmed)) {
    return _invalid('UPI VPA contains whitespace', [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI VPA contains whitespace characters', 'HIGH', null),
    ]);
  }

  // ── 2. Structural split on @ ───────────────────────────────────────────────
  const atCount = (trimmed.match(/@/g) || []).length;
  if (atCount === 0) {
    return _invalid('UPI VPA missing @ separator', [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI VPA is missing the required @ separator', 'HIGH', null),
    ]);
  }
  if (atCount > 1) {
    return _invalid('UPI VPA contains multiple @ characters', [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI VPA contains multiple @ characters', 'HIGH', null),
    ]);
  }

  const atIdx = trimmed.indexOf('@');
  const rawLocalpart = trimmed.slice(0, atIdx);
  const rawHandle    = trimmed.slice(atIdx + 1);

  // ── 3. Canonicalize (lowercase only — no information loss) ─────────────────
  const localpart = rawLocalpart.toLowerCase();
  const handle    = rawHandle.toLowerCase();

  const evidence = [];

  // ── 4. Localpart validation ────────────────────────────────────────────────
  if (localpart.length === 0) {
    return _invalid('UPI VPA localpart is empty', [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI VPA localpart (before @) is empty', 'HIGH', null),
    ]);
  }
  if (localpart.length > MAX_LOCALPART) {
    return _invalid(`UPI localpart exceeds ${MAX_LOCALPART} characters`, [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI localpart exceeds maximum length', 'HIGH',
        `Length: ${localpart.length}, max: ${MAX_LOCALPART}`),
    ]);
  }
  if (!LOCALPART_RE.test(localpart)) {
    return _invalid('UPI VPA localpart contains invalid characters or structure', [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI localpart failed character/structure validation', 'HIGH',
        'Localpart must start and end with alphanumeric; may contain . _ - in between'),
    ]);
  }
  // Reject consecutive dots (common in phishing VPAs).
  if (/\.\./.test(localpart)) {
    return _invalid('UPI VPA localpart contains consecutive dots', [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI localpart contains consecutive dots', 'HIGH', null),
    ]);
  }

  // ── 5. Handle validation ───────────────────────────────────────────────────
  if (handle.length === 0) {
    return _invalid('UPI VPA handle (after @) is empty', [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI handle is empty', 'HIGH', null),
    ]);
  }
  if (handle.length > MAX_HANDLE) {
    return _invalid(`UPI handle exceeds ${MAX_HANDLE} characters`, [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI handle exceeds maximum length', 'HIGH',
        `Length: ${handle.length}, max: ${MAX_HANDLE}`),
    ]);
  }
  if (!HANDLE_RE.test(handle)) {
    return _invalid('UPI VPA handle contains invalid characters or structure', [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI handle failed character/structure validation', 'MEDIUM',
        'Handle must start and end with alphanumeric; may contain dots'),
    ]);
  }
  if (/\.\./.test(handle)) {
    return _invalid('UPI VPA handle contains consecutive dots', [
      _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI handle contains consecutive dots', 'MEDIUM', null),
    ]);
  }

  // ── 6. Heuristic / suspicious-pattern checks (valid VPA, extra evidence) ───

  // 6a. Suspicious handles
  if (SUSPICIOUS_HANDLES.has(handle)) {
    const handleEvidence = _evidence(
      'UPI_VALIDATION', 'UPI_PARSER', null,
      `UPI handle "@${handle}" is associated with high-frequency spoofing`, 'HIGH',
      'This PSP handle is commonly impersonated in UPI fraud. ' +
      'Verify the VPA independently before any transaction.'
    );
    HANDLE_HEURISTIC_EVIDENCE.add(handleEvidence);
    evidence.push(handleEvidence);
  }

  // 6b. Suspicious localpart patterns
  for (const { re, label } of SUSPICIOUS_LOCALPART_PATTERNS) {
    if (re.test(localpart)) {
      evidence.push(_evidence(
        'UPI_VALIDATION', 'UPI_PARSER', null,
        `UPI localpart matches suspicious pattern: ${label}`, 'HIGH',
        `Localpart "${localpart}" matches a pattern associated with UPI fraud.`
      ));
      break; // one structural warning per VPA is enough; DB lookup provides granular hits
    }
  }

  // 6c. All-digit localpart (legitimate for some bank VPAs but flagged INFO)
  if (/^\d+$/.test(localpart)) {
    evidence.push(_evidence(
      'UPI_VALIDATION', 'UPI_PARSER', null,
      'UPI localpart is purely numeric', 'INFO',
      'All-digit localparts are used by some banks (e.g. account@bank) but also in scam VPAs.'
    ));
  }

  const canonical = `${localpart}@${handle}`;
  return {
    valid: true,
    canonical,
    localpart,
    handle,
    evidence,
    invalidReason: null,
  };
}


// ── UPI deep-link (upi://pay?...) ─────────────────────────────────────────────

const UPI_URI_MAX_PARAMS = 25;
const KNOWN_UPI_PARAMS = new Set([
  'pa', 'pn', 'am', 'mam', 'cu', 'tn', 'tr', 'tid', 'mc', 'url',
  'mode', 'purpose', 'orgid', 'sign', 'qrmedium', 'tier',
]);
const AMOUNT_RE = /^\d{1,9}(\.\d{1,2})?$/;
const UPI_LIMIT_INR = 100000; // common per-transaction UPI ceiling (INR 1,00,000)
const MAX_PAYEE_NAME = 100;
const MAX_NOTE = 100;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;

function _decodeComponent(str) {
  // Malformed percent-encoding must be rejected, never silently passed through.
  return decodeURIComponent(str);
}

/**
 * Parse a UPI payment deep link of the approved form
 *   upi://pay?pa=<vpa>&pn=<name>&am=<amount>&cu=INR[&tn=<note>...]
 *
 * Scheme and action are case-insensitive; parameter names are matched
 * case-insensitively; the VPA goes through parseUpi() unchanged (no UPI
 * validation is weakened). The result additionally carries non-sensitive
 * facts about the optional parameters. Raw parameter values are never
 * returned except the canonical VPA.
 *
 * @param {string} raw
 * @returns {UpiParseResult & {action:string|null, amount:number|null, currency:string|null}}
 */
function parseUpiUri(raw) {
  const fail = (reason, evidence) => ({
    ..._invalid(reason, evidence), action: null, amount: null, currency: null,
  });
  const bad = (reason, finding, severity = 'HIGH', details = null) =>
    fail(reason, [_evidence('UPI_VALIDATION', 'UPI_PARSER', null, finding, severity, details)]);

  if (typeof raw !== 'string') return fail('Input must be a string', []);
  const trimmed = raw.trim();
  if (trimmed.length === 0) return fail('UPI link is empty', []);
  if (trimmed.length > LIMITS.SCAN_PAYLOAD_BYTES) {
    return bad('UPI link too long', 'UPI link exceeds the maximum size');
  }
  if (CONTROL_CHARS_RE.test(trimmed)) {
    return bad('UPI link contains control characters', 'UPI link contains control characters');
  }

  const m = /^upi:\/\/([^?#/]*)(?:\/)?(?:\?([^#]*))?(#.*)?$/i.exec(trimmed);
  if (!m) return bad('Not a upi://<action>?<params> link', 'Payload is not a well-formed UPI payment link');

  const action = m[1].toLowerCase();
  if (action !== 'pay') {
    return {
      ..._invalid(`Unsupported UPI action "${action.slice(0, 20)}"`, [
        _evidence('UPI_VALIDATION', 'UPI_PARSER', null,
          'UPI link uses an unsupported action; only "pay" links are analysed', 'HIGH',
          'Other actions (for example collect requests) can request money from you.'),
      ]),
      action: null, amount: null, currency: null,
    };
  }

  const query = m[2] || '';
  if (query === '') return bad('UPI link has no parameters', 'UPI link has no parameters (payee address "pa" is required)');

  const pairs = query.split('&').filter((x) => x.length > 0);
  if (pairs.length > UPI_URI_MAX_PARAMS) {
    return bad('Too many UPI parameters', 'UPI link has an unusually large number of parameters', 'HIGH',
      `Received ${pairs.length}; max is ${UPI_URI_MAX_PARAMS}`);
  }

  const params = new Map();
  for (const pair of pairs) {
    const eq = pair.indexOf('=');
    const rawKey = eq === -1 ? pair : pair.slice(0, eq);
    const rawVal = eq === -1 ? '' : pair.slice(eq + 1);
    let key; let val;
    try {
      key = _decodeComponent(rawKey).toLowerCase();
      val = _decodeComponent(rawVal);
    } catch (_) {
      return bad('Malformed percent-encoding in UPI link', 'UPI link contains malformed percent-encoding');
    }
    if (CONTROL_CHARS_RE.test(key) || CONTROL_CHARS_RE.test(val)) {
      return bad('UPI parameter contains control characters', 'UPI link contains encoded control characters');
    }
    if (!/^[a-z0-9_]{1,32}$/.test(key)) {
      return bad('Invalid UPI parameter name', 'UPI link contains an invalid parameter name');
    }
    if (params.has(key)) {
      return bad(`Duplicate UPI parameter "${key}"`, 'UPI link repeats a parameter (ambiguous payee or amount)', 'HIGH',
        `Parameter: ${key}`);
    }
    params.set(key, val);
  }

  if (!params.has('pa') || params.get('pa').trim() === '') {
    return bad('Missing payee address (pa)', 'UPI link is missing the required payee address (pa)');
  }

  // The VPA itself goes through the unchanged strict parser.
  const vpa = parseUpi(params.get('pa'));
  const evidence = [...vpa.evidence];
  if (!vpa.valid) {
    return { ...vpa, action: null, amount: null, currency: null };
  }

  // ── optional parameters ────────────────────────────────────────────────────
  let amount = null;
  if (params.has('am')) {
    const am = params.get('am').trim();
    if (!AMOUNT_RE.test(am)) {
      return {
        ..._invalid('Invalid amount (am)', [
          _evidence('UPI_VALIDATION', 'UPI_PARSER', null, 'UPI amount is not a valid decimal number', 'HIGH',
            'Amount must be a positive decimal with at most two fractional digits.'),
        ]),
        action: null, amount: null, currency: null,
      };
    }
    amount = Number(am);
    if (amount === 0) {
      evidence.push(_evidence('UPI_VALIDATION', 'UPI_PARSER', null, 'UPI amount is zero', 'LOW', null));
    } else if (amount > UPI_LIMIT_INR) {
      evidence.push(_evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI amount exceeds the usual per-transaction limit', 'MEDIUM',
        `Amount is above INR ${UPI_LIMIT_INR}. Confirm the amount independently.`));
    }
  }

  let currency = null;
  if (params.has('cu')) {
    currency = params.get('cu').trim().toUpperCase();
    if (currency !== 'INR') {
      evidence.push(_evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI currency is not INR', 'MEDIUM', 'UPI payments are denominated in INR only.'));
    }
  }

  if (params.has('pn')) {
    const pn = params.get('pn');
    if (pn.length > MAX_PAYEE_NAME) {
      evidence.push(_evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI payee name is unusually long', 'MEDIUM', `Length ${pn.length}; max expected ${MAX_PAYEE_NAME}`));
    }
    if (/@|https?:\/\/|www\./i.test(pn)) {
      evidence.push(_evidence('UPI_VALIDATION', 'UPI_PARSER', null,
        'UPI payee name contains a payment address or web link', 'HIGH',
        'A payee name that looks like an address or URL is a common deception technique.'));
    }
  }

  if (params.has('tn') && params.get('tn').length > MAX_NOTE) {
    evidence.push(_evidence('UPI_VALIDATION', 'UPI_PARSER', null,
      'UPI transaction note is unusually long', 'LOW', null));
  }

  if (params.has('url') && params.get('url').trim() !== '') {
    evidence.push(_evidence('UPI_VALIDATION', 'UPI_PARSER', null,
      'UPI link carries an additional URL parameter (not visited)', 'MEDIUM',
      'Payment links normally do not need an embedded URL.'));
  }

  const unexpected = [...params.keys()].filter((k) => !KNOWN_UPI_PARAMS.has(k));
  if (unexpected.length > 0) {
    evidence.push(_evidence('UPI_VALIDATION', 'UPI_PARSER', null,
      `UPI link contains ${unexpected.length} unexpected parameter(s)`, 'INFO',
      `Names: ${unexpected.slice(0, 5).join(', ')}`));
  }

  if (m[3]) {
    evidence.push(_evidence('UPI_VALIDATION', 'UPI_PARSER', null,
      'UPI link has a trailing fragment which was ignored', 'INFO', null));
  }

  return {
    valid: true,
    canonical: vpa.canonical,
    localpart: vpa.localpart,
    handle: vpa.handle,
    evidence,
    invalidReason: null,
    action: 'pay',
    amount,
    currency,
  };
}

// ── Helpers ────────────────────────────────────────────────────────────────────

function _invalid(reason, evidence) {
  return { valid: false, canonical: null, localpart: null, handle: null, evidence, invalidReason: reason };
}

/**
 * Build a well-typed evidence item.
 * @param {string} type       - EVIDENCE_TYPES value
 * @param {string} source     - EVIDENCE_SOURCES value
 * @param {string|null} indicatorId
 * @param {string} finding    - max EVIDENCE_FINDING_MAX_CHARS
 * @param {string} severity   - SEVERITIES value
 * @param {string|null} details
 * @returns {object}
 */
function _evidence(type, source, indicatorId, finding, severity, details) {
  const item = { type, source, indicatorId: indicatorId || null, finding, severity };
  if (details != null) item.details = details.slice(0, LIMITS.EVIDENCE_DETAILS_MAX_CHARS);
  // Truncate finding to schema limit.
  item.finding = finding.slice(0, LIMITS.EVIDENCE_FINDING_MAX_CHARS);
  return item;
}

module.exports = { parseUpi, parseUpiUri, isHandleHeuristic, _evidence };

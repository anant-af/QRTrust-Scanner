'use strict';

/**
 * Payload input validation + classifier.
 *
 * Supported payload types (and ONLY these): URL, UPI, TEXT.
 *   - URL  : starts with http:// or https:// (case-insensitive scheme)
 *   - UPI  : starts with upi:// (case-insensitive scheme)
 *   - TEXT : everything else (including other schemes such as javascript:,
 *            tel:, WIFI:, bare VPAs) — those are analysed as text.
 *
 * Classification is purely syntactic and deterministic. It does not decide
 * whether the payload is VALID for its type; the type-specific analyzer does
 * (a "URL" that cannot be parsed becomes an INVALID scan, not an error).
 */

const { LIMITS } = require('../models/constants');

const URL_RE = /^https?:\/\//i;
const UPI_RE = /^upi:\/\//i;

/**
 * @param {unknown} raw
 * @returns {{ok:true, payloadType:'URL'|'UPI'|'TEXT', value:string} |
 *           {ok:false, code:'PAYLOAD_REQUIRED'|'PAYLOAD_TOO_LARGE', message:string}}
 */
function classifyPayload(raw) {
  if (typeof raw !== 'string') {
    return { ok: false, code: 'PAYLOAD_REQUIRED', message: 'payload must be a non-empty string' };
  }
  if (Buffer.byteLength(raw, 'utf8') > LIMITS.SCAN_PAYLOAD_BYTES) {
    return {
      ok: false,
      code: 'PAYLOAD_TOO_LARGE',
      message: `payload exceeds the ${LIMITS.SCAN_PAYLOAD_BYTES}-byte limit`,
    };
  }
  const value = raw.trim();
  if (value.length === 0) {
    return { ok: false, code: 'PAYLOAD_REQUIRED', message: 'payload must be a non-empty string' };
  }
  if (URL_RE.test(value)) return { ok: true, payloadType: 'URL', value };
  if (UPI_RE.test(value)) return { ok: true, payloadType: 'UPI', value };
  return { ok: true, payloadType: 'TEXT', value: raw }; // TEXT keeps original (analysis normalizes)
}

module.exports = { classifyPayload };

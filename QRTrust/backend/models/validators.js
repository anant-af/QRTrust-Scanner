'use strict';

const {
  LIMITS,
  BCRYPT_HASH_PATTERN,
  RISK_SCORE_BANDS,
  UNSCORED_RISK_LEVELS,
  CONFIRMED_THREAT_GATE,
} = require('./constants');

const BCRYPT_HASH_REGEX = new RegExp(BCRYPT_HASH_PATTERN);

function isPlainObject(v) {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function isBcryptHash(v) {
  return typeof v === 'string' && BCRYPT_HASH_REGEX.test(v);
}

/** True if the string has credentials (user-info) in its authority section. */
function hasUserInfo(raw) {
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(raw);
  return !!m && m[1].includes('@');
}

/**
 * http(s) URL carrying NO query, NO fragment and NO credentials.
 * (A bare "?" or "#" is rejected too, since URL parsing would silently drop it.)
 */
function isUrlWithoutSensitiveParts(raw) {
  if (typeof raw !== 'string' || /\s/.test(raw)) return false;
  let u;
  try {
    u = new URL(raw);
  } catch (_) {
    return false;
  }
  if (!['http:', 'https:'].includes(u.protocol)) return false;
  if (/[?#]/.test(raw)) return false;
  if (u.search || u.hash || u.username || u.password) return false;
  if (hasUserInfo(raw)) return false;
  return true;
}

/** Stored URL scan target must be exactly origin + pathname. */
function isMinimizedUrl(raw) {
  if (!isUrlWithoutSensitiveParts(raw)) return false;
  const u = new URL(raw);
  return raw === u.origin + u.pathname;
}

/** DOMAIN indicators: lowercase, no trailing dot, no URL/whitespace characters. */
function isCanonicalDomain(raw) {
  if (typeof raw !== 'string' || raw.length === 0) return false;
  if (raw !== raw.toLowerCase()) return false;
  if (raw.endsWith('.') || raw.startsWith('.')) return false;
  if (/[\s/?#@:\\]/.test(raw)) return false;
  return true;
}

/** Recursively reject Mongo-operator-like or prototype-polluting keys. */
function hasUnsafeKeys(value, depth = 0) {
  if (depth > 10) return true;
  if (Array.isArray(value)) return value.some((v) => hasUnsafeKeys(v, depth + 1));
  if (value && typeof value === 'object' && !(value instanceof Date) && value._bsontype === undefined) {
    for (const key of Object.keys(value)) {
      if (key.startsWith('$') || key.includes('.') || key === '__proto__') return true;
      if (hasUnsafeKeys(value[key], depth + 1)) return true;
    }
  }
  return false;
}

function isValidAuditMetadata(v) {
  if (v === undefined) return true;
  if (!isPlainObject(v)) return false;
  if (hasUnsafeKeys(v)) return false;
  let json;
  try {
    json = JSON.stringify(v);
  } catch (_) {
    return false;
  }
  return Buffer.byteLength(json, 'utf8') <= LIMITS.AUDIT_METADATA_MAX_BYTES;
}

/**
 * Cross-field rule: riskScore is null for INVALID/UNKNOWN/UNAVAILABLE and
 * inside the approved band otherwise.
 */
function isRiskScoreConsistent(level, score) {
  const s = score === undefined ? null : score;
  if (UNSCORED_RISK_LEVELS.includes(level)) return s === null;
  const band = RISK_SCORE_BANDS[level];
  if (!band) return true; // invalid level is reported by the enum validator
  if (typeof s !== 'number' || !Number.isFinite(s)) return false;
  if (s < band.min) return false;
  return band.maxInclusive ? s <= band.max : s < band.max;
}

/**
 * CONFIRMED_THREAT gate: VERIFIED + HIGH + ACTIVE. An indicator merely
 * existing is NOT sufficient. Works on documents or plain objects.
 */
function qualifiesForConfirmedThreat(ind) {
  return (
    !!ind &&
    ind.verification === CONFIRMED_THREAT_GATE.verification &&
    ind.confidence === CONFIRMED_THREAT_GATE.confidence &&
    ind.status === CONFIRMED_THREAT_GATE.status
  );
}

module.exports = {
  qualifiesForConfirmedThreat,
  isPlainObject,
  isBcryptHash,
  isUrlWithoutSensitiveParts,
  isMinimizedUrl,
  isCanonicalDomain,
  hasUnsafeKeys,
  isValidAuditMetadata,
  isRiskScoreConsistent,
};

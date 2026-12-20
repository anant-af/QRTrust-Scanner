'use strict';

/**
 * Single source of truth for every enum and limit in the FINAL DATABASE
 * SPECIFICATION. Mongoose schemas and MongoDB $jsonSchema validators are
 * both built from these values so the layers cannot drift apart.
 */

const COLLECTIONS = Object.freeze({
  USERS: 'users',
  SCANS: 'scans',
  THREAT_INDICATORS: 'threatIndicators',
  REPORTS: 'reports',
  AUDIT_EVENTS: 'auditEvents',
});

const USER_ROLES = Object.freeze(['ADMIN']);

const PAYLOAD_TYPES = Object.freeze(['URL', 'UPI', 'TEXT']);
const ANALYSIS_STATUSES = Object.freeze(['PENDING', 'PROCESSING', 'COMPLETED', 'FAILED']);
const RISK_LEVELS = Object.freeze([
  'CONFIRMED_THREAT',
  'SUSPICIOUS',
  'NO_KNOWN_INDICATORS',
  'UNKNOWN',
  'UNAVAILABLE',
  'INVALID',
]);

// riskScore MUST be null for these levels.
const UNSCORED_RISK_LEVELS = Object.freeze(['UNKNOWN', 'UNAVAILABLE', 'INVALID']);

// Approved score bands. min inclusive; max exclusive except CONFIRMED_THREAT (<= 100).
const RISK_SCORE_BANDS = Object.freeze({
  NO_KNOWN_INDICATORS: Object.freeze({ min: 0, max: 20, maxInclusive: false }),
  SUSPICIOUS: Object.freeze({ min: 20, max: 80, maxInclusive: false }),
  CONFIRMED_THREAT: Object.freeze({ min: 80, max: 100, maxInclusive: true }),
});

const EVIDENCE_TYPES = Object.freeze([
  'THREAT_INDICATOR',
  'URL_SECURITY',
  'REDIRECT',
  'UPI_VALIDATION',
  'PAYLOAD_VALIDATION',
]);
const EVIDENCE_SOURCES = Object.freeze([
  'INTERNAL_THREAT_DB',
  'URL_INSPECTOR',
  'REDIRECT_INSPECTOR',
  'UPI_PARSER',
  'PAYLOAD_VALIDATOR',
]);
const SEVERITIES = Object.freeze(['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);

const INDICATOR_TYPES = Object.freeze(['DOMAIN', 'URL', 'UPI', 'PATTERN']);
const VERIFICATIONS = Object.freeze(['UNVERIFIED', 'VERIFIED']);
const CONFIDENCES = Object.freeze(['LOW', 'MEDIUM', 'HIGH']);
const INDICATOR_STATUSES = Object.freeze(['ACTIVE', 'INACTIVE', 'EXPIRED']);

// CONFIRMED_THREAT gate: an indicator qualifies ONLY when all three hold.
const CONFIRMED_THREAT_GATE = Object.freeze({
  verification: 'VERIFIED',
  confidence: 'HIGH',
  status: 'ACTIVE',
});

const REPORT_STATUSES = Object.freeze(['OPEN', 'PENDING', 'UNDER_REVIEW', 'RESOLVED', 'ACCEPTED', 'REJECTED']);

const AUDIT_ACTIONS = Object.freeze([
  'ADMIN_CREATED',
  'THREAT_CREATED',
  'THREAT_UPDATED',
  'THREAT_DISABLED',
  'REPORT_REVIEWED',
  'AUTH_SECURITY_EVENT',
]);
const AUDIT_RESULTS = Object.freeze(['SUCCESS', 'FAILURE']);

const LIMITS = Object.freeze({
  // --- explicitly approved ---
  SCAN_PAYLOAD_BYTES: 8 * 1024, // enforced at the API layer (scan task); NOT the 16 KB HTTP limit
  EVIDENCE_MAX_ENTRIES: 20,
  INDICATORS_FOUND_MAX_ENTRIES: 20,
  EVIDENCE_FINDING_MAX_CHARS: 500,
  EVIDENCE_DETAILS_MAX_CHARS: 2048,
  LLM_EXPLANATION_MAX_CHARS: 2000,
  LLM_KEY_FINDINGS_MAX_ENTRIES: 10,
  LLM_USER_ADVICE_MAX_CHARS: 1000,
  THREAT_INDICATOR_MAX_CHARS: 2048,
  THREAT_DESCRIPTION_MAX_CHARS: 1000,
  REPORT_REASON_MAX_CHARS: 200,
  REPORT_DESCRIPTION_MAX_CHARS: 2000,
  AUDIT_METADATA_MAX_BYTES: 4 * 1024,

  // --- defensive bounds for fields the spec leaves unbounded (see report) ---
  MINIMIZED_TARGET_MAX_CHARS: 8 * 1024, // derived from the approved 8 KB scan payload limit
  LLM_KEY_FINDING_ITEM_MAX_CHARS: 500,
  SCAN_ID_LENGTH: 24,
  THREAT_PROVENANCE_MAX_CHARS: 256,
  AUDIT_TARGET_TYPE_MAX_CHARS: 64,
});

// bcrypt modular-crypt format: $2a/$2b/$2y$ + cost 04-31 + 53 chars (22 salt + 31 hash).
const BCRYPT_HASH_PATTERN = '^\\$2[aby]\\$(0[4-9]|[12][0-9]|3[01])\\$[./A-Za-z0-9]{53}$';

module.exports = {
  COLLECTIONS,
  USER_ROLES,
  PAYLOAD_TYPES,
  ANALYSIS_STATUSES,
  RISK_LEVELS,
  UNSCORED_RISK_LEVELS,
  RISK_SCORE_BANDS,
  EVIDENCE_TYPES,
  EVIDENCE_SOURCES,
  SEVERITIES,
  INDICATOR_TYPES,
  VERIFICATIONS,
  CONFIDENCES,
  INDICATOR_STATUSES,
  CONFIRMED_THREAT_GATE,
  REPORT_STATUSES,
  AUDIT_ACTIONS,
  AUDIT_RESULTS,
  LIMITS,
  BCRYPT_HASH_PATTERN,
};

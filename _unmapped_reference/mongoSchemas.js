'use strict';

/**
 * MongoDB-side ($jsonSchema) validators: the third validation layer.
 * Built from the same constants as the Mongoose schemas.
 *
 * Every schema sets additionalProperties:false so unlisted fields (email,
 * userId, reporterId, raw payload, IP address, ...) are rejected by the
 * database itself.
 *
 * Known limits of this layer (enforced only by the Mongoose layer):
 *  - audit metadata 4 KB size cap and "$"/"." key rule
 *  - DOMAIN/URL indicator canonical-form checks
 *  - CONFIRMED_THREAT gate verification against threatIndicators (needs a lookup)
 */

const {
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
  REPORT_STATUSES,
  AUDIT_ACTIONS,
  AUDIT_RESULTS,
  LIMITS,
  BCRYPT_HASH_PATTERN,
  COLLECTIONS,
} = require('../QRTrust/backend/models/constants');

const objectId = { bsonType: 'objectId' };
const nullableObjectId = { bsonType: ['objectId', 'null'] };
const date = { bsonType: 'date' };
const nullableDate = { bsonType: ['date', 'null'] };
const str = (maxLength, extra = {}) => ({ bsonType: 'string', maxLength, ...extra });
const strEnum = (values) => ({ bsonType: 'string', enum: [...values] });

// Anchored http(s) URL, no credentials, no query, no fragment, no whitespace.
const MINIMIZED_URL_PATTERN = '^https?://[^/@?#\\s]+(/[^?#\\s]*)?$';

function scoreBranch(level) {
  const band = RISK_SCORE_BANDS[level];
  const score = { bsonType: ['int', 'double'], minimum: band.min, maximum: band.max };
  if (!band.maxInclusive) score.exclusiveMaximum = true;
  return { properties: { riskLevel: { enum: [level] }, riskScore: score } };
}

const users = {
  bsonType: 'object',
  additionalProperties: false,
  required: ['passwordHash', 'role', 'isActive', 'createdAt', 'updatedAt'],
  properties: {
    _id: objectId,
    passwordHash: { bsonType: 'string', pattern: BCRYPT_HASH_PATTERN },
    role: strEnum(USER_ROLES),
    isActive: { bsonType: 'bool' },
    createdAt: date,
    updatedAt: date,
  },
};

const evidenceItem = {
  bsonType: 'object',
  additionalProperties: false,
  required: ['type', 'source', 'finding', 'severity'],
  properties: {
    type: strEnum(EVIDENCE_TYPES),
    source: strEnum(EVIDENCE_SOURCES),
    indicatorId: nullableObjectId,
    finding: str(LIMITS.EVIDENCE_FINDING_MAX_CHARS),
    severity: strEnum(SEVERITIES),
    details: str(LIMITS.EVIDENCE_DETAILS_MAX_CHARS),
  },
};

const scans = {
  bsonType: 'object',
  additionalProperties: false,
  required: ['payloadType', 'analysisStatus', 'riskScore', 'riskLevel', 'createdAt', 'updatedAt'],
  properties: {
    _id: objectId,
    payloadType: strEnum(PAYLOAD_TYPES),
    analysisStatus: strEnum(ANALYSIS_STATUSES),
    riskScore: { bsonType: ['int', 'double', 'null'], minimum: 0, maximum: 100 },
    riskLevel: strEnum(RISK_LEVELS),
    minimizedTarget: { bsonType: ['string', 'null'], maxLength: LIMITS.MINIMIZED_TARGET_MAX_CHARS },
    indicatorsFound: {
      bsonType: 'array',
      maxItems: LIMITS.INDICATORS_FOUND_MAX_ENTRIES,
      items: objectId,
    },
    evidence: { bsonType: 'array', maxItems: LIMITS.EVIDENCE_MAX_ENTRIES, items: evidenceItem },
    llmExplanation: {
      bsonType: ['object', 'null'],
      additionalProperties: false,
      required: ['explanation', 'keyFindings', 'userAdvice', 'generatedAt'],
      properties: {
        explanation: str(LIMITS.LLM_EXPLANATION_MAX_CHARS),
        keyFindings: {
          bsonType: 'array',
          maxItems: LIMITS.LLM_KEY_FINDINGS_MAX_ENTRIES,
          items: str(LIMITS.LLM_KEY_FINDING_ITEM_MAX_CHARS),
        },
        userAdvice: str(LIMITS.LLM_USER_ADVICE_MAX_CHARS),
        generatedAt: date,
      },
    },
    createdAt: date,
    updatedAt: date,
  },
  allOf: [
    {
      // riskScore null for INVALID/UNKNOWN/UNAVAILABLE; in-band otherwise.
      anyOf: [
        { properties: { riskLevel: { enum: [...UNSCORED_RISK_LEVELS] }, riskScore: { bsonType: 'null' } } },
        scoreBranch('NO_KNOWN_INDICATORS'),
        scoreBranch('SUSPICIOUS'),
        {
          ...scoreBranch('CONFIRMED_THREAT'),
          required: ['indicatorsFound'],
          properties: {
            ...scoreBranch('CONFIRMED_THREAT').properties,
            indicatorsFound: { bsonType: 'array', minItems: 1 },
          },
        },
      ],
    },
    {
      // URL scans: minimizedTarget (when present) must be origin + pathname shaped.
      anyOf: [
        { properties: { payloadType: { enum: ['UPI', 'TEXT'] } } },
        { properties: { minimizedTarget: { bsonType: ['string', 'null'], pattern: MINIMIZED_URL_PATTERN } } },
      ],
    },
  ],
};

const threatIndicators = {
  bsonType: 'object',
  additionalProperties: false,
  required: [
    'indicator',
    'indicatorType',
    'provenance',
    'verification',
    'confidence',
    'status',
    'createdBy',
    'updatedBy',
    'createdAt',
    'updatedAt',
  ],
  properties: {
    _id: objectId,
    indicator: str(LIMITS.THREAT_INDICATOR_MAX_CHARS, { minLength: 1 }),
    indicatorType: strEnum(INDICATOR_TYPES),
    provenance: str(LIMITS.THREAT_PROVENANCE_MAX_CHARS, { minLength: 1 }),
    verification: strEnum(VERIFICATIONS),
    confidence: strEnum(CONFIDENCES),
    status: strEnum(INDICATOR_STATUSES),
    description: str(LIMITS.THREAT_DESCRIPTION_MAX_CHARS),
    firstSeenAt: nullableDate,
    lastSeenAt: nullableDate,
    expiresAt: nullableDate,
    reviewAt: nullableDate,
    createdBy: objectId,
    updatedBy: objectId,
    createdAt: date,
    updatedAt: date,
  },
};

const reports = {
  bsonType: 'object',
  additionalProperties: false,
  required: ['scanId', 'reason', 'status', 'createdAt', 'updatedAt'],
  properties: {
    _id: objectId,
    scanId: objectId,
    reason: str(LIMITS.REPORT_REASON_MAX_CHARS, { minLength: 1 }),
    description: str(LIMITS.REPORT_DESCRIPTION_MAX_CHARS),
    status: strEnum(REPORT_STATUSES),
    reviewedBy: nullableObjectId,
    reviewedAt: nullableDate,
    createdAt: date,
    updatedAt: date,
  },
};

const auditEvents = {
  bsonType: 'object',
  additionalProperties: false,
  required: ['action', 'targetType', 'result', 'createdAt'],
  properties: {
    _id: objectId,
    actorId: nullableObjectId,
    action: strEnum(AUDIT_ACTIONS),
    targetType: str(LIMITS.AUDIT_TARGET_TYPE_MAX_CHARS, { minLength: 1 }),
    targetId: nullableObjectId,
    result: strEnum(AUDIT_RESULTS),
    metadata: { bsonType: 'object' },
    createdAt: date,
  },
};

module.exports = Object.freeze({
  [COLLECTIONS.USERS]: users,
  [COLLECTIONS.SCANS]: scans,
  [COLLECTIONS.THREAT_INDICATORS]: threatIndicators,
  [COLLECTIONS.REPORTS]: reports,
  [COLLECTIONS.AUDIT_EVENTS]: auditEvents,
});

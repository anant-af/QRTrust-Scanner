'use strict';

const mongoose = require('mongoose');
const {
  COLLECTIONS,
  INDICATOR_TYPES,
  VERIFICATIONS,
  CONFIDENCES,
  INDICATOR_STATUSES,
  CONFIRMED_THREAT_GATE,
  LIMITS,
} = require('./constants');
const {
  isCanonicalDomain,
  isUrlWithoutSensitiveParts,
  qualifiesForConfirmedThreat,
} = require('./validators');

const { ObjectId } = mongoose.Schema.Types;

// Persisted indicators must already be in canonical form. This layer only
// VALIDATES canonical form; the canonicalizing transform (and the
// canonicalize -> lookup -> update-or-create flow) is a later service task.
function indicatorMatchesType() {
  const value = this.indicator;
  if (typeof value !== 'string') return true; // required/type validators report it
  switch (this.indicatorType) {
    case 'DOMAIN':
      return isCanonicalDomain(value);
    case 'URL':
      return isUrlWithoutSensitiveParts(value);
    default:
      return true; // UPI / PATTERN: no extra structural rule at this layer
  }
}

const canonicalValidator = {
  validator: indicatorMatchesType,
  message:
    'indicator is not in canonical form for its type (DOMAIN: lowercase, no trailing dot; URL: http(s) without query, fragment or credentials)',
};

const threatIndicatorSchema = new mongoose.Schema(
  {
    indicator: {
      type: String,
      required: true,
      trim: true,
      maxlength: LIMITS.THREAT_INDICATOR_MAX_CHARS,
      validate: canonicalValidator,
    },
    indicatorType: {
      type: String,
      required: true,
      enum: INDICATOR_TYPES,
      validate: canonicalValidator,
    },
    provenance: {
      type: String,
      required: true,
      trim: true,
      maxlength: LIMITS.THREAT_PROVENANCE_MAX_CHARS,
    },
    verification: { type: String, required: true, enum: VERIFICATIONS },
    confidence: { type: String, required: true, enum: CONFIDENCES },
    status: { type: String, required: true, enum: INDICATOR_STATUSES },
    description: { type: String, maxlength: LIMITS.THREAT_DESCRIPTION_MAX_CHARS },
    firstSeenAt: { type: Date },
    lastSeenAt: { type: Date },
    expiresAt: { type: Date },
    reviewAt: { type: Date },
    createdBy: { type: ObjectId, ref: 'User', required: true },
    updatedBy: { type: ObjectId, ref: 'User', required: true },
    createdAt: { type: Date, required: true, default: Date.now, immutable: true },
    updatedAt: { type: Date, required: true, default: Date.now },
  },
  {
    collection: COLLECTIONS.THREAT_INDICATORS,
    timestamps: true,
    versionKey: false,
    strict: 'throw',
    autoIndex: false,
    autoCreate: false,
  }
);

// Spec: { indicator: 1, indicatorType: 1 }, NON-UNIQUE. No TTL.
threatIndicatorSchema.index({ indicator: 1, indicatorType: 1 });

threatIndicatorSchema.statics.qualifiesForConfirmedThreat = qualifiesForConfirmedThreat;
threatIndicatorSchema.statics.CONFIRMED_THREAT_FILTER = CONFIRMED_THREAT_GATE; // for later lookup queries
threatIndicatorSchema.methods.qualifiesForConfirmedThreat = function () {
  return qualifiesForConfirmedThreat(this);
};

module.exports = mongoose.models.ThreatIndicator || mongoose.model('ThreatIndicator', threatIndicatorSchema);

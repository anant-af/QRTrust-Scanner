'use strict';

const mongoose = require('mongoose');
const { COLLECTIONS, REPORT_STATUSES, LIMITS } = require('./constants');

const { ObjectId } = mongoose.Schema.Types;

// Anonymous reports. NO reporterId, userId, IP address or any persistent
// anonymous identifier (strict: 'throw' rejects them).
// Reports are NOT automatic training data; only admin-validated findings may
// ever become controlled signals (future scope).
const reportSchema = new mongoose.Schema(
  {
    scanId: { type: ObjectId, ref: 'Scan', required: true },
    reason: { type: String, required: true, trim: true, minlength: 1, maxlength: LIMITS.REPORT_REASON_MAX_CHARS },
    description: { type: String, trim: true, maxlength: LIMITS.REPORT_DESCRIPTION_MAX_CHARS },
    status: { type: String, required: true, enum: REPORT_STATUSES },
    reviewedBy: { type: ObjectId, ref: 'User', default: null },
    reviewedAt: { type: Date, default: null },
    createdAt: { type: Date, required: true, default: Date.now, immutable: true },
    updatedAt: { type: Date, required: true, default: Date.now },
  },
  {
    collection: COLLECTIONS.REPORTS,
    timestamps: true,
    versionKey: false,
    strict: 'throw',
    autoIndex: false,
    autoCreate: false,
  }
);

// Spec: exactly these two. No reporterId index, no TTL.
reportSchema.index({ status: 1, createdAt: -1 });
reportSchema.index({ scanId: 1, createdAt: -1 });

module.exports = mongoose.models.Report || mongoose.model('Report', reportSchema);

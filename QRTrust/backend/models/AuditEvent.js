'use strict';

const mongoose = require('mongoose');
const { COLLECTIONS, AUDIT_ACTIONS, AUDIT_RESULTS, LIMITS } = require('./constants');
const { isValidAuditMetadata } = require('./validators');

const { ObjectId } = mongoose.Schema.Types;

/**
 * Application-level APPEND-ONLY audit record.
 *
 * This is an application convention enforced by Mongoose middleware. It is
 * NOT cryptographic immutability and NOT tamper-proof storage: anyone with
 * direct database access (or the raw driver via Model.collection) can still
 * modify or delete documents.
 *
 * System events use actorId = null. There is no fake SYSTEM user.
 */
const auditEventSchema = new mongoose.Schema(
  {
    actorId: { type: ObjectId, ref: 'User', default: null },
    action: { type: String, required: true, enum: AUDIT_ACTIONS },
    targetType: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: LIMITS.AUDIT_TARGET_TYPE_MAX_CHARS,
    },
    targetId: { type: ObjectId, default: null },
    result: { type: String, required: true, enum: AUDIT_RESULTS },
    metadata: {
      type: mongoose.Schema.Types.Mixed,
      validate: {
        validator: isValidAuditMetadata,
        message: `metadata must be a plain object of at most ${LIMITS.AUDIT_METADATA_MAX_BYTES} bytes without "$"/"." keys`,
      },
    },
    createdAt: { type: Date, required: true, default: Date.now, immutable: true },
  },
  {
    collection: COLLECTIONS.AUDIT_EVENTS,
    // No updatedAt: events are never updated.
    versionKey: false,
    strict: 'throw',
    autoIndex: false,
    autoCreate: false,
  }
);

// Spec: exactly these two. No TTL.
auditEventSchema.index({ actorId: 1, createdAt: -1 });
auditEventSchema.index({ createdAt: -1 });

class AppendOnlyViolationError extends Error {
  constructor(operation) {
    super(`auditEvents is append-only; "${operation}" is not allowed`);
    this.name = 'AppendOnlyViolationError';
  }
}

const BLOCKED_QUERY_OPS = [
  'updateOne',
  'updateMany',
  'replaceOne',
  'findOneAndUpdate',
  'findOneAndReplace',
  'deleteOne',
  'deleteMany',
  'findOneAndDelete',
];

for (const op of BLOCKED_QUERY_OPS) {
  auditEventSchema.pre(op, { document: false, query: true }, function () {
    throw new AppendOnlyViolationError(op);
  });
}

// Document-level mutation of an already-persisted event.
auditEventSchema.pre('save', function () {
  if (!this.isNew) throw new AppendOnlyViolationError('save (update existing)');
});
auditEventSchema.pre('deleteOne', { document: true, query: false }, function () {
  throw new AppendOnlyViolationError('deleteOne (document)');
});
auditEventSchema.pre('updateOne', { document: true, query: false }, function () {
  throw new AppendOnlyViolationError('updateOne (document)');
});

const AuditEvent = mongoose.models.AuditEvent || mongoose.model('AuditEvent', auditEventSchema);

// bulkWrite: only pure insertOne operations are permitted.
if (!AuditEvent.bulkWrite.__appendOnlyGuard) {
  const originalBulkWrite = AuditEvent.bulkWrite.bind(AuditEvent);
  const guarded = function bulkWrite(ops, ...rest) {
    const onlyInserts =
      Array.isArray(ops) && ops.every((op) => op && Object.keys(op).length === 1 && op.insertOne);
    if (!onlyInserts) return Promise.reject(new AppendOnlyViolationError('bulkWrite (non-insert)'));
    return originalBulkWrite(ops, ...rest);
  };
  guarded.__appendOnlyGuard = true;
  AuditEvent.bulkWrite = guarded;
}

AuditEvent.AppendOnlyViolationError = AppendOnlyViolationError;

module.exports = AuditEvent;

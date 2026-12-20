'use strict';

const mongoose = require('mongoose');
const { COLLECTIONS, USER_ROLES } = require('./constants');
const { isBcryptHash } = require('./validators');

// Admin accounts only. No email/username/name/profile fields (strict: 'throw'
// rejects any unknown field). There is no normal-user account system.
const userSchema = new mongoose.Schema(
  {
    passwordHash: {
      type: String,
      required: true,
      select: false, // never returned by default; auth task must opt in explicitly
      validate: { validator: isBcryptHash, message: 'passwordHash must be a bcrypt hash' },
    },
    role: { type: String, required: true, enum: USER_ROLES, default: 'ADMIN' },
    isActive: { type: Boolean, required: true, default: true },
    createdAt: { type: Date, required: true, default: Date.now, immutable: true },
    updatedAt: { type: Date, required: true, default: Date.now },
  },
  {
    collection: COLLECTIONS.USERS,
    timestamps: true,
    versionKey: false,
    strict: 'throw',
    autoIndex: false, // indexes are created explicitly by initDatabase()
    autoCreate: false, // collection (with $jsonSchema validator) is created by initDatabase()
  }
);

// Defense in depth: never serialize the hash.
userSchema.set('toJSON', {
  transform(_doc, ret) {
    delete ret.passwordHash;
    return ret;
  },
});
userSchema.set('toObject', {
  transform(_doc, ret) {
    delete ret.passwordHash;
    return ret;
  },
});

// No indexes beyond the automatic _id index (spec: NO email index).

module.exports = mongoose.models.User || mongoose.model('User', userSchema);

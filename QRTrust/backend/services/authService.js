'use strict';

/**
 * Authentication service — pure business logic, no HTTP concerns.
 *
 * Security rules enforced here:
 *  - passwordHash is NEVER logged or returned.
 *  - Generic error messages for all authentication failures.
 *  - JWT claims are minimal: sub (admin _id), role.
 *  - Admin must be role=ADMIN and isActive=true to authenticate.
 */

const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const config = require('../config');
const User = require('../models/User');
const AuditEvent = require('../models/AuditEvent');

// ──────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ──────────────────────────────────────────────────────────────────────────────

/** Canonical authentication-failure error. Message is intentionally generic. */
class AuthenticationError extends Error {
  constructor() {
    super('Authentication failed.');
    this.name = 'AuthenticationError';
    this.statusCode = 401;
  }
}

/** Thrown by middleware/guards for authorization failures. */
class AuthorizationError extends Error {
  constructor(message = 'Forbidden.') {
    super(message);
    this.name = 'AuthorizationError';
    this.statusCode = 403;
  }
}

/** Thrown when JWT is missing, malformed, expired or invalid. */
class TokenError extends Error {
  constructor(message = 'Invalid or missing token.') {
    super(message);
    this.name = 'TokenError';
    this.statusCode = 401;
  }
}

/**
 * Record an AUTH_SECURITY_EVENT in the audit log.
 * Never throws — audit failure must not block the response.
 * actorId is null when the identity has not been authenticated.
 */
async function recordSecurityEvent(actorId, result, metadata) {
  try {
    // Strip sensitive fields from metadata before persisting.
    const safe = { ...metadata };
    delete safe.password;
    delete safe.passwordHash;
    delete safe.token;

    await AuditEvent.create({
      actorId: actorId || null,
      action: 'AUTH_SECURITY_EVENT',
      targetType: 'auth',
      targetId: null,
      result,
      metadata: safe,
    });
  } catch (err) {
    // Audit failure is logged but never surfaced to the caller.
    console.error('[audit] Failed to record security event:', err.name || 'Error');
  }
}

// ──────────────────────────────────────────────────────────────────────────────
// Token utilities
// ──────────────────────────────────────────────────────────────────────────────

/**
 * Issue a signed JWT for an authenticated admin.
 * Payload contains only the minimum required claims.
 */
function issueToken(admin) {
  const payload = {
    sub: admin._id.toString(),
    role: admin.role,
  };
  return jwt.sign(payload, config.jwt.secret, {
    algorithm: config.jwt.algorithm,
    expiresIn: config.jwt.expiresInSeconds,
  });
}

/**
 * Verify a JWT and return the decoded payload.
 * Throws TokenError for any verification failure.
 */
function verifyToken(token) {
  try {
    return jwt.verify(token, config.jwt.secret, {
      algorithms: [config.jwt.algorithm],
    });
  } catch (err) {
    // Do not surface internal jwt error details.
    throw new TokenError('Invalid or missing token.');
  }
}

// ──────────────────────────────────────────────────────────────────────────────
// Core auth operations
// ──────────────────────────────────────────────────────────────────────────────

/**
 * Validate input, look up admin, compare password, issue token.
 *
 * Failure path: always returns the SAME generic error regardless of whether:
 *  - adminId format is wrong
 *  - admin does not exist
 *  - admin is inactive
 *  - password is wrong
 *
 * The only exception is input-shape validation (missing fields, bad ObjectId
 * format) which is handled by the route/controller layer before calling here.
 */
async function loginAdmin(adminId, password) {
  // Find active ADMIN — explicitly select passwordHash (it is select:false).
  let admin;
  try {
    admin = await User.findOne({ _id: adminId, role: 'ADMIN', isActive: true }).select(
      '+passwordHash'
    );
  } catch (_err) {
    // e.g. CastError if adminId slips through — treat as auth failure.
    await recordSecurityEvent(null, 'FAILURE', { reason: 'lookup_error' });
    throw new AuthenticationError();
  }

  if (!admin) {
    // Constant-time simulation: perform a dummy bcrypt compare so the response
    // timing does not reveal whether the admin ID exists.
    await bcrypt.compare(password, '$2b$12$invalidhashpaddingtomakeconstarnt.AAAAAAAAAAAAAAAAAAA');
    await recordSecurityEvent(null, 'FAILURE', { reason: 'admin_not_found' });
    throw new AuthenticationError();
  }

  const match = await bcrypt.compare(password, admin.passwordHash);
  if (!match) {
    await recordSecurityEvent(admin._id, 'FAILURE', { reason: 'wrong_password' });
    throw new AuthenticationError();
  }

  const token = issueToken(admin);

  await recordSecurityEvent(admin._id, 'SUCCESS', { action: 'login' });

  // Return the token only. The admin object must NOT include passwordHash.
  return { token };
}

/**
 * Stateless JWT logout.
 *
 * LIMITATION (by design): JWT is stateless. Without an approved token
 * blacklist collection the server cannot invalidate a token before its
 * 15-minute TTL expires. This function records the logout event and returns
 * a client-side guidance response. The caller (frontend) must discard the
 * token immediately.
 *
 * Task 4 does NOT add a sixth collection. The spec explicitly forbids
 * inventing a token blacklist.
 */
async function logoutAdmin(adminId) {
  await recordSecurityEvent(adminId || null, 'SUCCESS', { action: 'logout' });
  return {
    message:
      'Logout acknowledged. Discard your token client-side. ' +
      'Server-side invalidation is not available for stateless JWTs.',
  };
}

/**
 * Hash a plain-text password with bcrypt using the configured rounds.
 * Used by the createAdmin bootstrap script and any future privileged
 * admin-management operations that store a new credential.
 */
async function hashPassword(plaintext) {
  return bcrypt.hash(plaintext, config.bcrypt.rounds);
}

/**
 * Re-authenticate an admin with their current password.
 *
 * Security primitive for privileged admin-management operations that must
 * verify the acting admin's credential even when a valid JWT already exists.
 * The only approved role is ADMIN; there is no promotion target role.
 *
 * Returns the verified admin document (without passwordHash in JSON output).
 * Throws AuthenticationError on any failure.
 */
async function reAuthAdmin(adminId, currentPassword) {
  let admin;
  try {
    admin = await User.findOne({ _id: adminId, role: 'ADMIN', isActive: true }).select(
      '+passwordHash'
    );
  } catch (_err) {
    throw new AuthenticationError();
  }

  if (!admin) throw new AuthenticationError();

  const match = await bcrypt.compare(currentPassword, admin.passwordHash);
  if (!match) {
    await recordSecurityEvent(adminId, 'FAILURE', { reason: 'reauth_wrong_password' });
    throw new AuthenticationError();
  }

  await recordSecurityEvent(adminId, 'SUCCESS', { action: 'reauth' });
  return admin;
}

/**
 * Atomically guard the last-admin constraint.
 *
 * Any write operation that could reduce the number of active admins (e.g.
 * deactivation) must go through this guard. It counts remaining active admins
 * INSIDE the same session transaction before applying the update, so a
 * concurrent operation cannot race past it.
 *
 * The only approved role is ADMIN; there is no promotion/demotion target.
 *
 * Throws LastAdminError (409) if the operation would leave zero active admins.
 */
async function atomicLastAdminGuard(session, targetAdminId, updateOp) {
  // Cast to ObjectId so the findOneAndUpdate filter is type-correct
  // whether a string or ObjectId is passed.
  const oid = new mongoose.Types.ObjectId(targetAdminId);

  // Count ALL active admins inside the transaction.
  // We avoid { $ne } in the filter because sanitizeFilter:true (set in db.js)
  // strips operator-keyed values from plain filter objects, causing a CastError.
  // Counting the total and checking <= 1 is logically equivalent to counting
  // "others excluding target == 0" and avoids any operator in the filter.
  const totalActiveAdmins = await User.countDocuments(
    { role: 'ADMIN', isActive: true },
    { session }
  );

  if (totalActiveAdmins <= 1) {
    const err = new Error('Cannot deactivate the last active admin.');
    err.name = 'LastAdminError';
    err.statusCode = 409;
    throw err;
  }

  // Safe to apply the update — at least one other active admin exists.
  return User.findOneAndUpdate(
    { _id: oid, role: 'ADMIN', isActive: true },
    updateOp,
    { session, new: true }
  );
}

module.exports = {
  AuthenticationError,
  AuthorizationError,
  TokenError,
  loginAdmin,
  logoutAdmin,
  hashPassword,
  reAuthAdmin,
  issueToken,
  verifyToken,
  recordSecurityEvent,
  atomicLastAdminGuard,
};

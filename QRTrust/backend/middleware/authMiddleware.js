'use strict';

/**
 * Authentication middleware.
 *
 * Reads the Bearer token from the Authorization header, verifies it,
 * loads the admin from MongoDB, and confirms isActive + ADMIN role.
 *
 * On success: attaches req.admin = { _id, role, isActive } (plain object, no
 * passwordHash).
 * On failure: returns 401 with a generic message. Never reveals why.
 */

const mongoose = require('mongoose');
const User = require('../models/User');
const { verifyToken, TokenError, AuthorizationError } = require('../services/authService');

/**
 * Extract the raw Bearer token from the Authorization header.
 * Returns null if the header is missing or not a Bearer token.
 */
function extractBearerToken(req) {
  const authHeader = req.headers['authorization'] || req.headers['Authorization'] || '';
  if (!authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  return token.length > 0 ? token : null;
}

/**
 * authenticate — verifies JWT, loads admin, confirms isActive + ADMIN role.
 * Attaches req.admin on success.
 */
async function authenticate(req, res, next) {
  const token = extractBearerToken(req);

  if (!token) {
    return res.status(401).json({
      error: { code: 'UNAUTHORIZED', message: 'Authentication required.' },
    });
  }

  let payload;
  try {
    payload = verifyToken(token);
  } catch (_err) {
    return res.status(401).json({
      error: { code: 'UNAUTHORIZED', message: 'Invalid or expired token.' },
    });
  }

  // Validate that sub is a valid ObjectId string before querying.
  if (!payload.sub || !mongoose.Types.ObjectId.isValid(payload.sub)) {
    return res.status(401).json({
      error: { code: 'UNAUTHORIZED', message: 'Invalid or expired token.' },
    });
  }

  // Do NOT trust the role from the token payload alone. Always load from DB.
  let admin;
  try {
    admin = await User.findOne({
      _id: payload.sub,
      role: 'ADMIN',
      isActive: true,
    }).lean();
  } catch (_err) {
    return res.status(401).json({
      error: { code: 'UNAUTHORIZED', message: 'Invalid or expired token.' },
    });
  }

  if (!admin) {
    // Admin not found, inactive, or not ADMIN role.
    return res.status(401).json({
      error: { code: 'UNAUTHORIZED', message: 'Invalid or expired token.' },
    });
  }

  // Attach identity. passwordHash is select:false so it is not present in
  // lean() result. Belt-and-suspenders: explicitly delete if somehow present.
  delete admin.passwordHash;

  req.admin = admin;
  return next();
}

// requireAdmin now lives in roleMiddleware.js; re-exported for backward compatibility.
const { requireAdmin } = require('./roleMiddleware');

module.exports = { authenticate, requireAdmin, extractBearerToken };

'use strict';

/**
 * Auth controller — thin HTTP layer over authService.
 *
 * Validates input format. Delegates all business logic to authService.
 * Never logs passwords, hashes, or tokens.
 */

const mongoose = require('mongoose');
const { loginAdmin, logoutAdmin, AuthenticationError } = require('../services/authService');

/**
 * POST /api/auth/login
 *
 * Body: { adminId: string, password: string }
 */
async function login(req, res, next) {
  try {
    const { adminId, password } = req.body || {};

    // Input presence check.
    if (!adminId || !password) {
      return res.status(400).json({
        error: { code: 'VALIDATION_ERROR', message: 'adminId and password are required.' },
      });
    }

    if (typeof adminId !== 'string' || typeof password !== 'string') {
      return res.status(400).json({
        error: { code: 'VALIDATION_ERROR', message: 'adminId and password must be strings.' },
      });
    }

    // Validate ObjectId format before hitting the database.
    if (!mongoose.Types.ObjectId.isValid(adminId)) {
      // Return 401 to avoid confirming whether the ID format is the problem
      // (prevents distinguishing "bad format" from "wrong ID").
      return res.status(401).json({
        error: { code: 'UNAUTHORIZED', message: 'Authentication failed.' },
      });
    }

    const { token } = await loginAdmin(adminId, password);

    return res.status(200).json({ token });
  } catch (err) {
    if (err instanceof AuthenticationError) {
      return res.status(401).json({
        error: { code: 'UNAUTHORIZED', message: 'Authentication failed.' },
      });
    }
    return next(err);
  }
}

/**
 * POST /api/auth/logout
 *
 * Requires authenticated request (Bearer token via authenticate middleware).
 * JWT is stateless — server cannot truly invalidate the token before TTL.
 * The client must discard the token. This endpoint records the audit event.
 */
async function logout(req, res, next) {
  try {
    const adminId = req.admin ? req.admin._id : null;
    const result = await logoutAdmin(adminId);
    return res.status(200).json(result);
  } catch (err) {
    return next(err);
  }
}

module.exports = { login, logout };

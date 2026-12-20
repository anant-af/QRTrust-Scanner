'use strict';

const express = require('express');
const rateLimit = require('express-rate-limit');

const { login, logout }  = require('../controllers/authController');
const { authenticate }   = require('../middleware/authMiddleware');
const { loginBody }      = require('../middleware/validationMiddleware');

const router = express.Router();

/**
 * Login-specific rate limiter.
 * 10 attempts per 15-minute window per IP.
 * The global /api rate limit (app.js) still applies on top.
 *
 * NOTE: In-memory store — not distributed. See middleware/rateLimits.js caveat.
 */
const loginRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: {
      code: 'RATE_LIMITED',
      message: 'Too many login attempts. Please try again later.',
    },
  },
});

// Admin authentication only. No normal-user accounts.
// Body limit: 512 B — only { adminId, password }.
router.post('/login', loginRateLimit, loginBody, login);

// Logout requires a valid token (authenticate) to record the audit event.
router.post('/logout', authenticate, logout);

module.exports = router;


'use strict';

/**
 * Role middleware.
 *
 * requireAdmin — authorization gate for /api/admin/* routes.
 * Must be used AFTER authenticate (authMiddleware.js). Confirms the attached
 * admin has the ADMIN role. This is a second-layer guard; the DB query in
 * authenticate already filters by role, but this makes the intent explicit.
 */
function requireAdmin(req, res, next) {
  if (!req.admin || req.admin.role !== 'ADMIN') {
    return res.status(403).json({
      error: { code: 'FORBIDDEN', message: 'Admin access required.' },
    });
  }
  return next();
}

module.exports = { requireAdmin };

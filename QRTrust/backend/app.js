'use strict';

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

const config = require('./config');
const routes = require('./routes');

const app = express();

app.disable('x-powered-by');
// Trust exactly N reverse-proxy hops (TRUST_PROXY, default 0). Behind Render
// set TRUST_PROXY=1 so req.ip is the real client and the per-IP rate limits do
// not collapse every user onto the proxy's address. A hop COUNT (never `true`)
// is used so a client cannot spoof X-Forwarded-For beyond the trusted hops.
if (config.trustProxy > 0) app.set('trust proxy', config.trustProxy);

app.use(helmet());

// Exact-origin allowlist only. No wildcard; empty list = no cross-origin.
app.use(
  cors({
    origin(origin, cb) {
      if (!origin || config.cors.origins.includes(origin)) return cb(null, true);
      return cb(null, false);
    },
    methods: ['GET', 'POST', 'PATCH', 'DELETE'], // DELETE: DELETE /api/admin/threats/:id (soft-disable)
    allowedHeaders: ['Content-Type', 'Authorization'],
  })
);

// NOTE: there is intentionally NO global express.json() here. A global parser
// runs before the routers and marks the request as already parsed, which makes
// every smaller route-level parser (middleware/bodyLimits.js) a no-op and so
// bypasses the approved per-route limits (scan 8 KB, threat/report 2 KB,
// review/login 512 B). Each route that accepts a body mounts its own parser.
// Routes without a route-level parser never read a request body.

app.use(
  '/api',
  rateLimit({
    windowMs: config.rateLimit.windowMs,
    max: config.rateLimit.max,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: { code: 'RATE_LIMITED', message: 'Too many requests.' } },
  })
);

app.use('/api', routes);

app.use((_req, res) => {
  res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Route not found.' } });
});

// Generic error handler: never leaks stack traces or internals.
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: { code: 'PAYLOAD_TOO_LARGE', message: 'Payload too large.' } });
  }
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: { code: 'BAD_JSON', message: 'Malformed JSON body.' } });
  }
  console.error('[error]', err && err.name ? err.name : 'UnknownError');
  return res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error.' } });
});

module.exports = app;

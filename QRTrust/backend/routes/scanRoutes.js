'use strict';

const express = require('express');
const scanCtrl = require('../controllers/scanController');
const { scanRateLimit, scanReadRateLimit } = require('../middleware/rateLimitMiddleware');
const { scanBody } = require('../middleware/validationMiddleware');

const router = express.Router();

// PUBLIC (anonymous)
// POST: body limit 8 KB (route-level parser), 30 req/min per IP — each scan
//       performs DNS/TLS/HTTP and optionally an LLM call.
// GET : 60 req/min per IP; returns the reduced public view of a scan.
router.post('/analyze', scanRateLimit, scanBody, scanCtrl.analyze);
router.get('/:id', scanReadRateLimit, scanCtrl.getScan);

module.exports = router;

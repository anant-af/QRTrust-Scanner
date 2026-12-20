'use strict';

const express = require('express');
const reportCtrl               = require('../controllers/reportController');
const { reportSubmitRateLimit } = require('../middleware/rateLimitMiddleware');
const { reportBody }            = require('../middleware/validationMiddleware');

const router = express.Router();

// PUBLIC (anonymous) â€” no auth. Never stores IP or identity.
// Body limit: 2 KB â€” reason + description only.
// Rate limit: 20 req/min per IP.
router.post('/', reportSubmitRateLimit, reportBody, reportCtrl.submitReport);

router.get('/', reportCtrl.listReports);
module.exports = router;


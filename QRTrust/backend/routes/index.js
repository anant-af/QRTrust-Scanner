'use strict';

const express = require('express');

const router = express.Router();

router.use('/scan', require('./scanRoutes'));
router.use('/reports', require('./reportRoutes'));
router.use('/auth', require('./authRoutes'));
router.use('/admin', require('./adminRoutes'));

module.exports = router;

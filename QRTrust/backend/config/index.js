'use strict';

// Loads .env (if present) then validates. Fails fast at require-time.
require('dotenv').config();

const { loadEnv } = require('./env');

module.exports = loadEnv(process.env);

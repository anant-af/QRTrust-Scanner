'use strict';

const mongoose = require('mongoose');
const config = require('.');
const { initDatabase } = require('../../../_unmapped_reference/initDatabase');

// Security defaults: strip query operators from user-supplied filters.
mongoose.set('sanitizeFilter', true);
mongoose.set('strictQuery', true);

async function connectDb() {
  await mongoose.connect(config.mongoUri, {
    serverSelectionTimeoutMS: 5000,
  });
  // Do not log the URI: it may contain credentials.
  console.log('[db] MongoDB connected');
  await initDatabase(mongoose.connection);
}

async function disconnectDb() {
  await mongoose.disconnect();
}

module.exports = { connectDb, disconnectDb };

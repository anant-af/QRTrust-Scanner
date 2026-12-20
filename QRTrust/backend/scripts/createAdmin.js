#!/usr/bin/env node
'use strict';

/**
 * createAdmin.js — One-shot initial admin bootstrap.
 *
 * Usage:
 *   node scripts/createAdmin.js
 *
 * Rules (enforced):
 *  - Allowed ONLY when zero admins/users exist in the database.
 *  - Reads password from STDIN (not argv, not env, not log).
 *  - Stores only bcrypt hash. Plaintext password is never logged.
 *  - Creates an ADMIN_CREATED AuditEvent with actorId = null.
 *  - Exits non-zero on failure.
 */

require('dotenv').config();

const { makePrompter } = require('./lib/prompt');
const mongoose = require('mongoose');

// Load and validate env before doing anything else.
const { loadEnv } = require('../config/env');
let config;
try {
  config = loadEnv(process.env);
} catch (err) {
  console.error('[createAdmin] Environment error:', err.message);
  process.exit(1);
}

const { initDatabase } = require('../models/initDatabase');
const User = require('../models/User');
const AuditEvent = require('../models/AuditEvent');
const { hashPassword } = require('../services/authService');

// ──────────────────────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────────────────────

async function main() {
  console.log('[createAdmin] Connecting to MongoDB…');

  mongoose.set('sanitizeFilter', true);
  mongoose.set('strictQuery', true);

  await mongoose.connect(config.mongoUri, { serverSelectionTimeoutMS: 10000 });
  console.log('[createAdmin] Connected.');

  await initDatabase(mongoose.connection);

  // BOOTSTRAP GUARD: refuse if any user/admin already exists.
  const existingCount = await User.countDocuments({});
  if (existingCount > 0) {
    console.error(
      '[createAdmin] REFUSED: An admin already exists. ' +
        'Initial bootstrap is only allowed when the users collection is empty.'
    );
    await mongoose.disconnect();
    process.exit(1);
  }

  // Collect password securely from STDIN.
  const prompter = makePrompter();
  const password = await prompter.ask('Enter admin password (input hidden): ');
  if (!password || password.length < 8) {
    prompter.close();
    console.error('[createAdmin] Password must be at least 8 characters.');
    await mongoose.disconnect();
    process.exit(1);
  }

  const confirmPassword = await prompter.ask('Confirm admin password: ');
  prompter.close();
  if (password !== confirmPassword) {
    console.error('[createAdmin] Passwords do not match.');
    await mongoose.disconnect();
    process.exit(1);
  }

  console.log('[createAdmin] Hashing password…');
  const passwordHash = await hashPassword(password);
  // NEVER log the plaintext password.

  const session = await mongoose.startSession();
  let adminId;
  try {
    await session.withTransaction(async () => {
      // Double-check inside transaction to guard against TOCTOU.
      const countInTx = await User.countDocuments({}, { session });
      if (countInTx > 0) {
        throw new Error('Admin already exists (race condition detected).');
      }

      const [admin] = await User.create(
        [{ passwordHash, role: 'ADMIN', isActive: true }],
        { session }
      );
      adminId = admin._id;

      await AuditEvent.create(
        [
          {
            actorId: null, // system-initiated; no authenticated actor yet
            action: 'ADMIN_CREATED',
            targetType: 'User',
            targetId: admin._id,
            result: 'SUCCESS',
            metadata: { note: 'Initial admin bootstrap via createAdmin.js' },
          },
        ],
        { session }
      );
    });
  } finally {
    await session.endSession();
  }

  console.log('[createAdmin] Admin created successfully.');
  console.log(`[createAdmin] Admin ObjectId: ${adminId}`);
  console.log('[createAdmin] Store this ID securely — it is your login identifier.');

  await mongoose.disconnect();
}

main().catch((err) => {
  // Never log a password. The error message itself should be safe.
  console.error('[createAdmin] Fatal error:', err.name || 'Error', '-', err.message);
  mongoose.disconnect().finally(() => process.exit(1));
});

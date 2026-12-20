'use strict';

const mongoose = require('../QRTrust/backend/node_modules/mongoose');
const { models } = require('./models_index');
const mongoSchemas = require('./mongoSchemas');
const { COLLECTIONS } = require('../QRTrust/backend/models/constants');

const APPROVED = Object.values(COLLECTIONS);

/**
 * Creates (or updates) each approved collection with its $jsonSchema
 * validator, then creates the approved indexes. Idempotent. Never drops
 * collections or indexes, and never creates a collection outside the five
 * approved ones.
 */
async function initDatabase(connection = mongoose.connection) {
  const db = connection.db;
  const existing = new Set(
    (await db.listCollections({}, { nameOnly: true }).toArray()).map((c) => c.name)
  );

  for (const name of APPROVED) {
    const options = {
      validator: { $jsonSchema: mongoSchemas[name] },
      validationLevel: 'strict',
      validationAction: 'error',
    };
    if (existing.has(name)) {
      await db.command({ collMod: name, ...options });
    } else {
      await db.createCollection(name, options);
    }
    await models[name].createIndexes();
  }

  const unexpected = [...existing].filter((n) => !APPROVED.includes(n) && !n.startsWith('system.'));
  if (unexpected.length > 0) {
    console.warn(`[db] WARNING: collections outside the approved five exist: ${unexpected.join(', ')}`);
  }
  console.log('[db] Collections, validators and indexes ready');
}

module.exports = { initDatabase };

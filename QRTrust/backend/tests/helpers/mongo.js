'use strict';

/**
 * Helpers shared by the real-MongoDB integration tests.
 *
 *  - assertSafeTestDb(): these suites DELETE data. Refuse to load when
 *    MONGODB_URI does not point at a database whose name contains "test"
 *    (override: ALLOW_DESTRUCTIVE_TESTS=1).
 *  - REQUIRE_MONGO=1 turns "MongoDB not reachable" from a skip into a FAILURE,
 *    so an environment problem can never masquerade as a green run.
 *  - REQUIRE_RS=<name> additionally requires the server to be a replica set of
 *    that name (transactions need one).
 */

function dbNameFromUri(uri) {
  const m = /^mongodb(?:\+srv)?:\/\/[^/]+\/([^?]*)/.exec(uri || '');
  return m ? decodeURIComponent(m[1]) : '';
}

function assertSafeTestDb() {
  const uri = process.env.MONGODB_URI || '';
  const name = dbNameFromUri(uri);
  if (process.env.ALLOW_DESTRUCTIVE_TESTS === '1') return;
  if (!/test/i.test(name)) {
    throw new Error(
      `Refusing to run destructive integration tests against database "${name || '(none)'}". ` +
      'Point MONGODB_URI at a dedicated database whose name contains "test" ' +
      '(e.g. mongodb://127.0.0.1:27017/qrtrust_test?replicaSet=rs0) or set ALLOW_DESTRUCTIVE_TESTS=1.'
    );
  }
}

function mongoRequired() {
  return process.env.REQUIRE_MONGO === '1';
}

/** Call instead of t.skip(): fails when MongoDB is mandatory. */
function skipOrFail(t, message) {
  if (mongoRequired()) throw new Error(`${message} (REQUIRE_MONGO=1 — refusing to skip)`);
  t.skip(message);
}

async function assertReplicaSet(connection) {
  const want = process.env.REQUIRE_RS;
  if (!want) return null;
  const hello = await connection.db.admin().command({ hello: 1 });
  if (hello.setName !== want) {
    throw new Error(`Expected replica set "${want}" but server reports setName=${hello.setName || '(standalone)'}`);
  }
  return hello.setName;
}

module.exports = { assertSafeTestDb, skipOrFail, mongoRequired, assertReplicaSet, dbNameFromUri };

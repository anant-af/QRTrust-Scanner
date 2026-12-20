'use strict';

/**
 * Runs the WHOLE suite against a real MongoDB replica set and refuses to
 * skip: REQUIRE_MONGO=1 makes "MongoDB unreachable" a failure and
 * REQUIRE_RS (default "rs0") requires the server to be that replica set.
 * Cross-platform (no shell env-var syntax). Files run one at a time because
 * the integration suites share a test database.
 *
 *   MONGODB_URI=mongodb://127.0.0.1:27017/qrtrust_test?replicaSet=rs0 npm run test:mongo
 */

const { spawnSync } = require('node:child_process');

const env = {
  ...process.env,
  MONGODB_URI: process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/qrtrust_test?replicaSet=rs0',
  REQUIRE_MONGO: '1',
  REQUIRE_RS: process.env.REQUIRE_RS || 'rs0',
};

const r = spawnSync(process.execPath, ['--test', '--test-concurrency=1'], { stdio: 'inherit', env });
process.exit(r.status === null ? 1 : r.status);

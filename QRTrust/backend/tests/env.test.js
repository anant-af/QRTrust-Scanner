'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { loadEnv, JWT_EXPIRES_IN_SECONDS } = require('../config/env');

const GOOD = {
  MONGODB_URI: 'mongodb://127.0.0.1:27017/qrtrust',
  JWT_SECRET: 'a'.repeat(48),
};

test('valid minimal env loads with safe defaults', () => {
  const c = loadEnv(GOOD);
  assert.strictEqual(c.port, 4000);
  assert.strictEqual(c.bcrypt.rounds, 12);
  assert.strictEqual(c.llm.enabled, false);
  assert.deepStrictEqual([...c.cors.origins], []);
});

test('JWT expiry is fixed at 15 minutes and not env-configurable', () => {
  const c = loadEnv({ ...GOOD, JWT_EXPIRES_IN: '30d' });
  assert.strictEqual(JWT_EXPIRES_IN_SECONDS, 900);
  assert.strictEqual(c.jwt.expiresInSeconds, 900);
});

test('missing MONGODB_URI and JWT_SECRET are rejected', () => {
  assert.throws(() => loadEnv({}), /MONGODB_URI is required[\s\S]*JWT_SECRET is required/);
});

test('short or placeholder JWT_SECRET is rejected', () => {
  assert.throws(() => loadEnv({ ...GOOD, JWT_SECRET: 'short' }), /at least 32/);
  assert.throws(
    () => loadEnv({ ...GOOD, JWT_SECRET: 'REPLACE_WITH_RANDOM_SECRET_OF_AT_LEAST_32_CHARS' }),
    /placeholder/
  );
});

test('error messages do not leak the secret value', () => {
  try {
    loadEnv({ ...GOOD, JWT_SECRET: 'tooshort-secret' });
    assert.fail('should throw');
  } catch (e) {
    assert.ok(!e.message.includes('tooshort-secret'));
  }
});

test('non-loopback Mongo host rejected outside production', () => {
  assert.throws(
    () => loadEnv({ ...GOOD, MONGODB_URI: 'mongodb://db.example.com:27017/qrtrust' }),
    /localhost/
  );
});

test('bcrypt rounds bounded 10-15', () => {
  assert.throws(() => loadEnv({ ...GOOD, BCRYPT_ROUNDS: '4' }), /BCRYPT_ROUNDS/);
  assert.throws(() => loadEnv({ ...GOOD, BCRYPT_ROUNDS: '20' }), /BCRYPT_ROUNDS/);
});

test('wildcard CORS origin rejected', () => {
  assert.throws(() => loadEnv({ ...GOOD, CORS_ORIGINS: '*' }), /CORS_ORIGINS/);
});

test('LLM enabled requires provider, model and key', () => {
  assert.throws(() => loadEnv({ ...GOOD, LLM_ENABLED: 'true' }), /LLM_PROVIDER is required/);
});

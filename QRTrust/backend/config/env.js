'use strict';

/**
 * Pure environment validation. Takes a plain object (e.g. process.env) and
 * returns a frozen, typed config. Throws ONE error listing every problem.
 * Error messages never echo secret values.
 */

const NODE_ENVS = ['development', 'test', 'production'];
const LLM_PROVIDERS = ['openai', 'together', 'mistral', 'openai-compatible', 'gemini', 'google'];
const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]', '::1'];

// Fixed by project decision; intentionally NOT read from the environment.
const JWT_EXPIRES_IN_SECONDS = 15 * 60;

function parseInteger(raw, { name, def, min, max }, errors) {
  if (raw === undefined || raw === '') return def;
  if (!/^\d+$/.test(raw)) {
    errors.push(`${name} must be an integer`);
    return def;
  }
  const n = Number(raw);
  if (n < min || n > max) {
    errors.push(`${name} must be between ${min} and ${max}`);
    return def;
  }
  return n;
}

function parseBoolean(raw, { name, def }, errors) {
  if (raw === undefined || raw === '') return def;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  errors.push(`${name} must be "true" or "false"`);
  return def;
}

function loadEnv(source) {
  const errors = [];
  const env = source || {};

  // NODE_ENV
  const nodeEnv = env.NODE_ENV || 'development';
  if (!NODE_ENVS.includes(nodeEnv)) {
    errors.push(`NODE_ENV must be one of: ${NODE_ENVS.join(', ')}`);
  }

  // PORT
  const port = parseInteger(env.PORT, { name: 'PORT', def: 4000, min: 1, max: 65535 }, errors);

  // MONGODB_URI
  const mongoUri = env.MONGODB_URI;
  if (!mongoUri) {
    errors.push('MONGODB_URI is required');
  } else if (!/^mongodb:\/\//.test(mongoUri)) {
    errors.push('MONGODB_URI must start with mongodb://');
  } else if (nodeEnv !== 'production') {
    try {
      const host = new URL(mongoUri).hostname;
      if (!LOOPBACK_HOSTS.includes(host)) {
        errors.push('MONGODB_URI host must be localhost/127.0.0.1/::1 outside production');
      }
    } catch (_) {
      errors.push('MONGODB_URI is not a parseable single-host URI');
    }
  }

  // JWT_SECRET
  const jwtSecret = env.JWT_SECRET;
  if (!jwtSecret) {
    errors.push('JWT_SECRET is required');
  } else if (jwtSecret.length < 32) {
    errors.push('JWT_SECRET must be at least 32 characters');
  } else if (jwtSecret.startsWith('REPLACE_WITH')) {
    errors.push('JWT_SECRET is still the .env.example placeholder');
  }

  // bcrypt
  const bcryptRounds = parseInteger(
    env.BCRYPT_ROUNDS,
    { name: 'BCRYPT_ROUNDS', def: 12, min: 10, max: 15 },
    errors
  );

  // CORS
  const corsOrigins = (env.CORS_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const origin of corsOrigins) {
    if (origin === '*') {
      errors.push('CORS_ORIGINS must not contain "*"');
    } else {
      try {
        const u = new URL(origin);
        if (!['http:', 'https:'].includes(u.protocol) || u.origin !== origin) {
          errors.push(`CORS_ORIGINS entry is not a bare origin: ${origin}`);
        }
      } catch (_) {
        errors.push(`CORS_ORIGINS entry is not a valid origin: ${origin}`);
      }
    }
  }

  // Rate limit
  const rateLimitWindowMs = parseInteger(
    env.RATE_LIMIT_WINDOW_MS,
    { name: 'RATE_LIMIT_WINDOW_MS', def: 60000, min: 1000, max: 3600000 },
    errors
  );
  const rateLimitMax = parseInteger(
    env.RATE_LIMIT_MAX,
    { name: 'RATE_LIMIT_MAX', def: 120, min: 1, max: 100000 },
    errors
  );

  // Trusted reverse-proxy hops (Render = 1). 0 = do not trust X-Forwarded-*.
  // Numeric hop count only: `true` would let any client spoof its IP and
  // bypass the per-IP rate limits.
  const trustProxy = parseInteger(
    env.TRUST_PROXY,
    { name: 'TRUST_PROXY', def: 0, min: 0, max: 3 },
    errors
  );

  // LLM explanation layer (explanation-only; disabled by default)
  const llmEnabled = parseBoolean(env.LLM_ENABLED, { name: 'LLM_ENABLED', def: false }, errors);
  const llmTimeoutMs = parseInteger(
    env.LLM_TIMEOUT_MS,
    { name: 'LLM_TIMEOUT_MS', def: 8000, min: 500, max: 60000 },
    errors
  );
  if (llmEnabled) {
    for (const key of ['LLM_PROVIDER', 'LLM_MODEL', 'LLM_API_KEY']) {
      if (!env[key]) errors.push(`${key} is required when LLM_ENABLED=true`);
    }
    const provider = (env.LLM_PROVIDER || '').toLowerCase();
    if (provider && !LLM_PROVIDERS.includes(provider)) {
      errors.push(`LLM_PROVIDER must be one of: ${LLM_PROVIDERS.join(', ')}`);
    }
    if (provider === 'openai-compatible' && !env.LLM_BASE_URL) {
      errors.push('LLM_BASE_URL is required when LLM_PROVIDER=openai-compatible');
    }
  }
  if (env.LLM_BASE_URL) {
    try {
      const u = new URL(env.LLM_BASE_URL);
      if (u.protocol !== 'https:') errors.push('LLM_BASE_URL must use https');
      if (u.username || u.password) errors.push('LLM_BASE_URL must not contain credentials');
    } catch (_) {
      errors.push('LLM_BASE_URL must be a valid URL');
    }
  }

  if (errors.length > 0) {
    const err = new Error(`Invalid environment configuration:\n - ${errors.join('\n - ')}`);
    err.name = 'EnvValidationError';
    err.details = errors;
    throw err;
  }

  return Object.freeze({
    nodeEnv,
    isProduction: nodeEnv === 'production',
    port,
    mongoUri,
    jwt: Object.freeze({
      secret: jwtSecret,
      algorithm: 'HS256',
      expiresInSeconds: JWT_EXPIRES_IN_SECONDS,
    }),
    bcrypt: Object.freeze({ rounds: bcryptRounds }),
    cors: Object.freeze({ origins: Object.freeze(corsOrigins) }),
    trustProxy,
    rateLimit: Object.freeze({ windowMs: rateLimitWindowMs, max: rateLimitMax }),
    llm: Object.freeze({
      enabled: llmEnabled,
      provider: env.LLM_PROVIDER || '',
      model: env.LLM_MODEL || '',
      apiKey: env.LLM_API_KEY || '',
      baseUrl: env.LLM_BASE_URL || '',
      timeoutMs: llmTimeoutMs,
    }),
  });
}

module.exports = { loadEnv, JWT_EXPIRES_IN_SECONDS };


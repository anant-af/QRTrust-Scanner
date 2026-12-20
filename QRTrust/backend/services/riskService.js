'use strict';

/**
 * Deterministic Risk Engine — the security authority for QRTrust.
 *
 * ── Design guarantees ────────────────────────────────────────────────────────
 *  1. PURE FUNCTION: computeRisk(input) → RiskResult.
 *     No DB access, no network, no randomness, no side effects.
 *     The caller is responsible for gathering trusted signals before calling.
 *
 *  2. CLIENT DATA IS NEVER TRUSTED.
 *     The engine accepts only a structured input object produced by trusted
 *     backend services (threat lookup, URL inspector, UPI parser, text analyzer).
 *     Client-supplied riskScore, riskLevel, evidence, and indicators are
 *     never accepted as engine inputs.
 *
 *  3. LLM DOES NOT INFLUENCE RISK.
 *     LLM output (llmExplanation) is attached to scans for user-facing
 *     explanation only. It cannot alter the score or level produced here.
 *
 *  4. NO DOUBLE-COUNTING.
 *     Each signal source has a single contribution slot. Multiple findings of
 *     the same category accumulate only the highest applicable weight.
 *
 *  5. SCORE CAPPED AT 100.
 *
 * ── Approved signal weights ──────────────────────────────────────────────────
 *
 *  Threat indicators (max one contribution per indicator match):
 *    VERIFIED + HIGH   + ACTIVE  → +80
 *    VERIFIED + MEDIUM + ACTIVE  → +50
 *    VERIFIED + LOW    + ACTIVE  → +30
 *    UNVERIFIED (any confidence) → +10
 *
 *  URL / redirect signals (each contributes independently, no overlap):
 *    SSRF / private-range destination → +70
 *    Dangerous redirect               → +60
 *    Multiple suspicious redirects    → +25
 *    URL security anomaly             → +15
 *
 *  UPI signals:
 *    Malicious UPI indicator → +80
 *    Suspicious UPI finding  → +40
 *
 *  Text / payload:
 *    Suspicious payload pattern → +20
 *
 * ── Risk level determination ─────────────────────────────────────────────────
 *   score 0–19  → NO_KNOWN_INDICATORS
 *   score 20–79 → SUSPICIOUS
 *   score 80–100:
 *     → CONFIRMED_THREAT  if input.hasConfirmedThreatIndicator === true
 *     → SUSPICIOUS        otherwise (score clamped to 79 to keep schema valid)
 *
 *   INVALID / UNKNOWN / UNAVAILABLE → score null, propagated from input.
 *
 * @module riskEngine
 */

const { RISK_SCORE_BANDS, UNSCORED_RISK_LEVELS } = require('../models/constants');
const { qualifiesForConfirmedThreat }             = require('../models/validators');

// ── Weight table ─────────────────────────────────────────────────────────────

/**
 * Threat indicator weights by (verification, confidence).
 * UNVERIFIED flattens all confidence levels to +10.
 */
const INDICATOR_WEIGHTS = Object.freeze({
  VERIFIED_HIGH:   80,
  VERIFIED_MEDIUM: 50,
  VERIFIED_LOW:    30,
  UNVERIFIED:      10,
});

/** URL / redirect signal weights. */
const URL_WEIGHTS = Object.freeze({
  SSRF_PRIVATE:             70,
  DANGEROUS_REDIRECT:       60,
  MULTIPLE_SUSPICIOUS_REDIRECTS: 25,
  URL_SECURITY_ANOMALY:     15,
});

/** UPI signal weights. */
const UPI_WEIGHTS = Object.freeze({
  MALICIOUS_INDICATOR: 80,
  SUSPICIOUS_FINDING:  40,
});

/** Payload pattern weight. */
const PAYLOAD_WEIGHTS = Object.freeze({
  SUSPICIOUS_PATTERN: 20,
});

// ── Public types ──────────────────────────────────────────────────────────────

/**
 * @typedef {Object} ThreatIndicatorSignal
 * Single indicator match from the threat DB (trusted backend data only).
 * @property {string} verification  - 'VERIFIED' | 'UNVERIFIED'
 * @property {string} confidence    - 'HIGH' | 'MEDIUM' | 'LOW'
 * @property {string} status        - 'ACTIVE' | 'INACTIVE' | 'EXPIRED'
 * @property {string|null} [id]     - indicator _id (for indicatorsFound list)
 */

/**
 * @typedef {Object} UrlSignals
 * Trusted signals from the URL inspector (not client-supplied).
 * @property {boolean} [ssrf]                      - destination is SSRF/private-range
 * @property {boolean} [dangerousRedirect]          - redirect chain has dangerous step
 * @property {boolean} [multipleSuspiciousRedirects] - ≥2 suspicious redirects
 * @property {boolean} [securityAnomaly]            - other URL security anomaly
 */

/**
 * @typedef {Object} UpiSignals
 * Trusted signals from UPI parser + threat lookup.
 * @property {boolean} [maliciousIndicator] - UPI VPA matched a threat indicator
 * @property {boolean} [suspiciousFinding]  - UPI parser flagged structural suspicion
 */

/**
 * @typedef {Object} PayloadSignals
 * Trusted signals from text analysis service.
 * @property {boolean} [suspiciousPattern] - text analysis detected suspicious pattern
 */

/**
 * @typedef {Object} RiskInput
 * All fields are server-populated. No client value may flow in here.
 *
 * @property {string}                  payloadType               - 'URL'|'UPI'|'TEXT'
 * @property {ThreatIndicatorSignal[]} [indicators]              - matched threat indicators
 * @property {boolean}                 [hasConfirmedThreatIndicator] - true if any indicator is VERIFIED+HIGH+ACTIVE
 * @property {UrlSignals}              [urlSignals]
 * @property {UpiSignals}              [upiSignals]
 * @property {PayloadSignals}          [payloadSignals]
 * @property {'INVALID'|'UNKNOWN'|'UNAVAILABLE'|null} [specialStatus] - forces a null-score level
 */

/**
 * @typedef {Object} RiskResult
 * @property {number|null}  riskScore              - 0–100, or null for special statuses
 * @property {string}       riskLevel              - approved RISK_LEVELS value
 * @property {string[]}     contributingSignals    - human-readable list of what drove the score
 * @property {boolean}      hasConfirmedIndicator  - reflects input.hasConfirmedThreatIndicator
 */

// ── Core engine ───────────────────────────────────────────────────────────────

/**
 * Compute the deterministic risk score and level from trusted backend signals.
 *
 * This function is the ONLY place where riskScore and riskLevel are set.
 * It must never be bypassed.
 *
 * @param {RiskInput} input
 * @returns {RiskResult}
 */
function computeRisk(input) {
  if (!input || typeof input !== 'object') {
    return _special('INVALID');
  }

  // ── 1. Special status short-circuit ──────────────────────────────────────
  if (input.specialStatus) {
    const ss = input.specialStatus;
    if (UNSCORED_RISK_LEVELS.includes(ss)) {
      return _special(ss);
    }
  }

  let score = 0;
  const signals = []; // human-readable contributing signal descriptions

  // ── 2. Threat indicator contribution ─────────────────────────────────────
  // Rule: no double-counting. We take the single highest-weight indicator
  // contribution. Multiple indicator matches do NOT stack — the worst one wins.
  const indicators = Array.isArray(input.indicators) ? input.indicators : [];
  let maxIndicatorWeight = 0;
  let maxIndicatorLabel  = null;

  for (const ind of indicators) {
    const w = _indicatorWeight(ind);
    if (w > maxIndicatorWeight) {
      maxIndicatorWeight = w;
      maxIndicatorLabel  = _indicatorLabel(ind);
    }
  }

  if (maxIndicatorWeight > 0) {
    score += maxIndicatorWeight;
    signals.push(`Threat indicator: ${maxIndicatorLabel} (+${maxIndicatorWeight})`);
  }

  // ── 3. URL signals ────────────────────────────────────────────────────────
  // Each URL signal type has its own contribution slot (independent, no overlap).
  const url = input.urlSignals || {};

  if (url.ssrf) {
    score += URL_WEIGHTS.SSRF_PRIVATE;
    signals.push(`SSRF/private destination (+${URL_WEIGHTS.SSRF_PRIVATE})`);
  }

  if (url.dangerousRedirect) {
    score += URL_WEIGHTS.DANGEROUS_REDIRECT;
    signals.push(`Dangerous redirect (+${URL_WEIGHTS.DANGEROUS_REDIRECT})`);
  }

  if (url.multipleSuspiciousRedirects) {
    score += URL_WEIGHTS.MULTIPLE_SUSPICIOUS_REDIRECTS;
    signals.push(`Multiple suspicious redirects (+${URL_WEIGHTS.MULTIPLE_SUSPICIOUS_REDIRECTS})`);
  }

  if (url.securityAnomaly) {
    score += URL_WEIGHTS.URL_SECURITY_ANOMALY;
    signals.push(`URL security anomaly (+${URL_WEIGHTS.URL_SECURITY_ANOMALY})`);
  }

  // ── 4. UPI signals ────────────────────────────────────────────────────────
  // maliciousIndicator and suspiciousFinding are independent slots.
  const upi = input.upiSignals || {};

  if (upi.maliciousIndicator) {
    score += UPI_WEIGHTS.MALICIOUS_INDICATOR;
    signals.push(`Malicious UPI indicator (+${UPI_WEIGHTS.MALICIOUS_INDICATOR})`);
  }

  if (upi.suspiciousFinding) {
    score += UPI_WEIGHTS.SUSPICIOUS_FINDING;
    signals.push(`Suspicious UPI finding (+${UPI_WEIGHTS.SUSPICIOUS_FINDING})`);
  }

  // ── 5. Payload signals ────────────────────────────────────────────────────
  const payload = input.payloadSignals || {};

  if (payload.suspiciousPattern) {
    score += PAYLOAD_WEIGHTS.SUSPICIOUS_PATTERN;
    signals.push(`Suspicious payload pattern (+${PAYLOAD_WEIGHTS.SUSPICIOUS_PATTERN})`);
  }

  // ── 6. Cap at 100 ─────────────────────────────────────────────────────────
  score = Math.min(score, 100);

  // ── 7. Risk level determination ───────────────────────────────────────────
  // The gate is authoritative inside the engine: the caller's flag is necessary
  // but NOT sufficient. A VERIFIED + HIGH + ACTIVE indicator must actually be
  // present in `indicators`, so a bare `true` can never mint CONFIRMED_THREAT.
  const hasConfirmedIndicator =
    !!input.hasConfirmedThreatIndicator && indicators.some(qualifiesForConfirmedThreat);
  const riskLevel = _scoreToLevel(score, hasConfirmedIndicator);

  // If CONFIRMED_THREAT gate blocked the level we clamp the score to 79
  // so it remains consistent with the SUSPICIOUS band (schema requires this).
  const finalScore = _clampScoreForLevel(score, riskLevel);

  return {
    riskScore: finalScore,
    riskLevel,
    contributingSignals: signals,
    hasConfirmedIndicator,
  };
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/**
 * Map an indicator's verification + confidence to its weight.
 * INACTIVE / EXPIRED indicators contribute 0 (they have been disabled).
 */
function _indicatorWeight(ind) {
  if (!ind || ind.status !== 'ACTIVE') return 0;

  if (ind.verification === 'VERIFIED') {
    switch (ind.confidence) {
      case 'HIGH':   return INDICATOR_WEIGHTS.VERIFIED_HIGH;
      case 'MEDIUM': return INDICATOR_WEIGHTS.VERIFIED_MEDIUM;
      case 'LOW':    return INDICATOR_WEIGHTS.VERIFIED_LOW;
      default:       return 0;
    }
  }
  if (ind.verification === 'UNVERIFIED') {
    return INDICATOR_WEIGHTS.UNVERIFIED;
  }
  return 0;
}

function _indicatorLabel(ind) {
  if (!ind) return 'unknown';
  return `${ind.verification || '?'}/${ind.confidence || '?'}/ACTIVE`;
}

/**
 * Convert accumulated score to risk level.
 * Enforces the CONFIRMED_THREAT gate.
 */
function _scoreToLevel(score, hasConfirmedIndicator) {
  if (score >= RISK_SCORE_BANDS.CONFIRMED_THREAT.min) {
    // Gate: CONFIRMED_THREAT requires at least one VERIFIED+HIGH+ACTIVE indicator.
    if (hasConfirmedIndicator) return 'CONFIRMED_THREAT';
    // Without a qualifying indicator: downgrade to SUSPICIOUS.
    return 'SUSPICIOUS';
  }
  if (score >= RISK_SCORE_BANDS.SUSPICIOUS.min) {
    return 'SUSPICIOUS';
  }
  return 'NO_KNOWN_INDICATORS';
}

/**
 * When a score of ≥ 80 is downgraded to SUSPICIOUS (because the
 * CONFIRMED_THREAT gate was not met), clamp the score to 79 so it stays
 * within the SUSPICIOUS band and doesn't violate the schema's allOf rule.
 */
function _clampScoreForLevel(score, level) {
  if (level === 'SUSPICIOUS' && score >= RISK_SCORE_BANDS.CONFIRMED_THREAT.min) {
    return RISK_SCORE_BANDS.CONFIRMED_THREAT.min - 1; // 79
  }
  return score;
}

/** Return a special-status result (INVALID / UNKNOWN / UNAVAILABLE). */
function _special(status) {
  return {
    riskScore: null,
    riskLevel: status,
    contributingSignals: [],
    hasConfirmedIndicator: false,
  };
}

// ── Exported weights (for tests and future policy adjustments) ────────────────

module.exports = {
  computeRisk,
  // Export weight tables so tests can verify without magic numbers.
  INDICATOR_WEIGHTS,
  URL_WEIGHTS,
  UPI_WEIGHTS,
  PAYLOAD_WEIGHTS,
};

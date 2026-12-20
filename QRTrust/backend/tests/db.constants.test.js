'use strict';

const test = require('node:test');
const assert = require('node:assert');
const c = require('../models/constants');

test('exactly five approved collections', () => {
  assert.deepStrictEqual(
    Object.values(c.COLLECTIONS).sort(),
    ['auditEvents', 'reports', 'scans', 'threatIndicators', 'users']
  );
});

test('enums match the final database specification', () => {
  assert.deepStrictEqual([...c.USER_ROLES], ['ADMIN']);
  assert.deepStrictEqual([...c.PAYLOAD_TYPES], ['URL', 'UPI', 'TEXT']);
  assert.deepStrictEqual([...c.ANALYSIS_STATUSES], ['PENDING', 'PROCESSING', 'COMPLETED', 'FAILED']);
  assert.deepStrictEqual([...c.RISK_LEVELS], [
    'CONFIRMED_THREAT', 'SUSPICIOUS', 'NO_KNOWN_INDICATORS', 'UNKNOWN', 'UNAVAILABLE', 'INVALID',
  ]);
  assert.deepStrictEqual([...c.EVIDENCE_TYPES], [
    'THREAT_INDICATOR', 'URL_SECURITY', 'REDIRECT', 'UPI_VALIDATION', 'PAYLOAD_VALIDATION',
  ]);
  assert.deepStrictEqual([...c.EVIDENCE_SOURCES], [
    'INTERNAL_THREAT_DB', 'URL_INSPECTOR', 'REDIRECT_INSPECTOR', 'UPI_PARSER', 'PAYLOAD_VALIDATOR',
  ]);
  assert.deepStrictEqual([...c.SEVERITIES], ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
  assert.deepStrictEqual([...c.INDICATOR_TYPES], ['DOMAIN', 'URL', 'UPI', 'PATTERN']);
  assert.deepStrictEqual([...c.VERIFICATIONS], ['UNVERIFIED', 'VERIFIED']);
  assert.deepStrictEqual([...c.CONFIDENCES], ['LOW', 'MEDIUM', 'HIGH']);
  assert.deepStrictEqual([...c.INDICATOR_STATUSES], ['ACTIVE', 'INACTIVE', 'EXPIRED']);
  assert.deepStrictEqual([...c.REPORT_STATUSES], ['OPEN', 'UNDER_REVIEW', 'RESOLVED', 'REJECTED']);
  assert.deepStrictEqual([...c.AUDIT_ACTIONS], [
    'ADMIN_CREATED', 'THREAT_CREATED', 'THREAT_UPDATED',
    'THREAT_DISABLED', 'REPORT_REVIEWED', 'AUTH_SECURITY_EVENT',
  ]);
  assert.deepStrictEqual([...c.AUDIT_RESULTS], ['SUCCESS', 'FAILURE']);
});

test('approved numeric limits match the specification', () => {
  const L = c.LIMITS;
  assert.strictEqual(L.SCAN_PAYLOAD_BYTES, 8192);
  assert.strictEqual(L.EVIDENCE_MAX_ENTRIES, 20);
  assert.strictEqual(L.INDICATORS_FOUND_MAX_ENTRIES, 20);
  assert.strictEqual(L.EVIDENCE_FINDING_MAX_CHARS, 500);
  assert.strictEqual(L.EVIDENCE_DETAILS_MAX_CHARS, 2048);
  assert.strictEqual(L.LLM_EXPLANATION_MAX_CHARS, 2000);
  assert.strictEqual(L.LLM_KEY_FINDINGS_MAX_ENTRIES, 10);
  assert.strictEqual(L.LLM_USER_ADVICE_MAX_CHARS, 1000);
  assert.strictEqual(L.THREAT_INDICATOR_MAX_CHARS, 2048);
  assert.strictEqual(L.THREAT_DESCRIPTION_MAX_CHARS, 1000);
  assert.strictEqual(L.REPORT_REASON_MAX_CHARS, 200);
  assert.strictEqual(L.REPORT_DESCRIPTION_MAX_CHARS, 2000);
  assert.strictEqual(L.AUDIT_METADATA_MAX_BYTES, 4096);
});

test('score bands: 0-19 / 20-79 / 80-100', () => {
  assert.deepStrictEqual({ ...c.RISK_SCORE_BANDS.NO_KNOWN_INDICATORS }, { min: 0, max: 20, maxInclusive: false });
  assert.deepStrictEqual({ ...c.RISK_SCORE_BANDS.SUSPICIOUS }, { min: 20, max: 80, maxInclusive: false });
  assert.deepStrictEqual({ ...c.RISK_SCORE_BANDS.CONFIRMED_THREAT }, { min: 80, max: 100, maxInclusive: true });
  assert.deepStrictEqual([...c.UNSCORED_RISK_LEVELS], ['UNKNOWN', 'UNAVAILABLE', 'INVALID']);
});

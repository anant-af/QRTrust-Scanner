'use strict';

/**
 * Regression: THREAT_DISABLED audit metadata must record the ACTUAL previous
 * status (not the already-mutated INACTIVE). DB-free: model methods are stubbed.
 */

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);

const { test } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const ThreatIndicator = require('../models/ThreatIndicator');
const AuditEvent = require('../models/AuditEvent');
const { disableIndicator } = require('../services/threatService');

async function runDisable(initialStatus) {
  const id = new mongoose.Types.ObjectId();
  const actor = new mongoose.Types.ObjectId();
  const doc = {
    _id: id,
    indicator: 'evil.example',
    indicatorType: 'DOMAIN',
    status: initialStatus,
    async save() { this.saved = true; },
  };
  const audits = [];
  const origFind = ThreatIndicator.findById;
  const origCreate = AuditEvent.create;
  ThreatIndicator.findById = async () => doc;
  AuditEvent.create = async (a) => { audits.push(a); return a; };
  try {
    await disableIndicator(String(id), actor);
  } finally {
    ThreatIndicator.findById = origFind;
    AuditEvent.create = origCreate;
  }
  return { doc, audits };
}

for (const prev of ['ACTIVE', 'EXPIRED']) {
  test(`disableIndicator: THREAT_DISABLED records previousStatus=${prev}`, async () => {
    const { doc, audits } = await runDisable(prev);
    assert.equal(doc.status, 'INACTIVE');
    assert.equal(audits.length, 1);
    assert.equal(audits[0].action, 'THREAT_DISABLED');
    assert.equal(audits[0].metadata.previousStatus, prev);
  });
}

test('disableIndicator: already INACTIVE is idempotent and writes no audit event', async () => {
  const { doc, audits } = await runDisable('INACTIVE');
  assert.equal(doc.saved, undefined);
  assert.equal(audits.length, 0);
});

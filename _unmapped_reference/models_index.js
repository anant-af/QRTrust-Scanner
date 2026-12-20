'use strict';

const User = require('../QRTrust/backend/models/User');
const Scan = require('../QRTrust/backend/models/Scan');
const ThreatIndicator = require('../QRTrust/backend/models/ThreatIndicator');
const Report = require('../QRTrust/backend/models/Report');
const AuditEvent = require('../QRTrust/backend/models/AuditEvent');
const { COLLECTIONS } = require('../QRTrust/backend/models/constants');

// Exactly FIVE models/collections. Do not add a sixth without approval.
const models = Object.freeze({
  [COLLECTIONS.USERS]: User,
  [COLLECTIONS.SCANS]: Scan,
  [COLLECTIONS.THREAT_INDICATORS]: ThreatIndicator,
  [COLLECTIONS.REPORTS]: Report,
  [COLLECTIONS.AUDIT_EVENTS]: AuditEvent,
});

module.exports = { User, Scan, ThreatIndicator, Report, AuditEvent, models, COLLECTIONS };

'use strict';

/**
 * Threat matcher — batched, read-only lookup of ACTIVE indicators for the
 * values extracted from one scan (URL hops, hostnames, UPI VPA, TEXT content).
 *
 * One DB round-trip for exact-match types (URL / DOMAIN / UPI) and, for TEXT
 * payloads only, one bounded query for PATTERN indicators.
 *
 *  - Every candidate is canonicalized with the SAME canonicalizer used when
 *    indicators are stored, so lookup keys always equal stored keys.
 *  - DOMAIN matching includes parent domains: an indicator for `evil.com`
 *    matches `login.evil.com`. IP-literal hosts only match exactly.
 *  - Only status=ACTIVE documents are returned. Whether a match can produce
 *    CONFIRMED_THREAT is decided later from the returned documents'
 *    verification/confidence/status (qualifiesForConfirmedThreat) — never from
 *    anything the client sent.
 *  - PATTERN indicators are literal, case-insensitive substrings of the TEXT
 *    payload. At most MAX_PATTERNS_EVALUATED active patterns are evaluated.
 *  - $in/$or are marked trusted so mongoose's sanitizeFilter (enabled in
 *    config/db.js) does not neutralize them; all VALUES are canonicalized
 *    strings produced by the backend.
 */

const mongoose = require('mongoose');
const ipaddr = require('ipaddr.js');
const ThreatIndicator = require('../models/ThreatIndicator');
const { canonicalizeIndicator } = require('./indicatorCanonicalizer');

const MAX_PER_TYPE = 40;
const MAX_MATCHES = 100;
const MAX_PATTERNS_EVALUATED = 500;
const SELECT = '_id indicator indicatorType verification confidence status';

function parentDomains(host) {
  if (ipaddr.isValid(host)) return [host];
  const labels = host.split('.');
  const out = [];
  for (let i = 0; i < labels.length - 1; i += 1) out.push(labels.slice(i).join('.'));
  return out.length ? out : [host];
}

/** Build de-duplicated, canonical lookup keys. Never throws. */
function buildCandidates({ urls = [], hosts = [], upis = [] }) {
  const sets = { URL: new Set(), DOMAIN: new Set(), UPI: new Set() };
  const add = (type, raw) => {
    const c = canonicalizeIndicator(type, raw);
    if (c.ok && sets[type].size < MAX_PER_TYPE) sets[type].add(c.canonical);
  };
  urls.forEach((u) => add('URL', u));
  hosts.forEach((h) => parentDomains(h).forEach((d) => add('DOMAIN', d)));
  upis.forEach((v) => add('UPI', v));
  return { URL: [...sets.URL], DOMAIN: [...sets.DOMAIN], UPI: [...sets.UPI] };
}

/**
 * @param {{urls?:string[], hosts?:string[], upis?:string[], text?:string|null}} input
 * @returns {Promise<Array<{_id,indicator,indicatorType,verification,confidence,status}>>}
 * @throws on database failure (callers map that to UNAVAILABLE)
 */
async function findMatches(input) {
  const c = buildCandidates(input);
  const clauses = [];
  for (const type of ['URL', 'DOMAIN', 'UPI']) {
    if (c[type].length > 0) {
      clauses.push({ indicatorType: type, indicator: mongoose.trusted({ $in: c[type] }) });
    }
  }

  const found = new Map();
  if (clauses.length > 0) {
    const docs = await ThreatIndicator
      .find({ status: 'ACTIVE', $or: clauses })
      .select(SELECT)
      .limit(MAX_MATCHES)
      .lean();
    docs.forEach((d) => found.set(String(d._id), d));
  }

  if (typeof input.text === 'string' && input.text.length > 0) {
    const haystack = input.text.toLowerCase();
    const patterns = await ThreatIndicator
      .find({ status: 'ACTIVE', indicatorType: 'PATTERN' })
      .select(SELECT)
      .limit(MAX_PATTERNS_EVALUATED)
      .lean();
    for (const p of patterns) {
      if (p.indicator && haystack.includes(p.indicator)) found.set(String(p._id), p);
    }
  }

  return [...found.values()].slice(0, MAX_MATCHES);
}

module.exports = { findMatches, buildCandidates, parentDomains, MAX_PATTERNS_EVALUATED };

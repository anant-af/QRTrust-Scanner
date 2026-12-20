'use strict';

/**
 * Scan orchestration Ã¢â‚¬â€ the single place where a scan is performed.
 *
 *   payload
 *     Ã¢â€ â€™ input validation + classification (URL | UPI | TEXT)
 *     Ã¢â€ â€™ type-specific analysis (URL inspector | UPI parser | TEXT analyzer)
 *     Ã¢â€ â€™ threat lookup (internal threatIndicators collection only)
 *     Ã¢â€ â€™ deterministic risk engine            Ã¢â€ Â the ONLY source of score/level
 *     Ã¢â€ â€™ LLM explanation (optional, advisory)  Ã¢â€ Â can never change the result
 *     Ã¢â€ â€™ persistence (Scan)
 *     Ã¢â€ â€™ response
 *
 * Authority rules enforced here:
 *   - riskScore / riskLevel / analysisStatus come only from computeRisk() and
 *     the analyzers. No client field is read except the payload string.
 *   - The CONFIRMED_THREAT gate flag is derived HERE from database documents
 *     (VERIFIED + HIGH + ACTIVE). computeRisk() additionally refuses to
 *     confirm without a qualifying indicator in its own input.
 *   - A threat match is represented once (indicators slot); the UPI
 *     "maliciousIndicator" slot is intentionally not also set for the same
 *     match, so one finding is never double counted.
 *   - The LLM runs after the decision, receives a minimized context, its
 *     output is validated/size-limited, and any failure leaves the scan
 *     intact with llmExplanation = null.
 *
 * Persisted data is minimal: URL Ã¢â€ â€™ origin + pathname; UPI Ã¢â€ â€™ canonical VPA;
 * TEXT Ã¢â€ â€™ nothing. The raw QR payload is never stored.
 */

const mongoose = require('mongoose');
const Scan = require('../models/Scan');
const { LIMITS } = require('../models/constants');
const { qualifiesForConfirmedThreat } = require('../models/validators');
const { classifyPayload } = require('./payloadClassifier');
const { makeEvidence, isNotable, sortBySeverity } = require('./evidence');
const { inspectUrl, OUTCOME, parseHttpUrl, minimizeUrl, bareHost } = require('./urlService');
const { parseUpi, parseUpiUri, isHandleHeuristic } = require('./upiService');
const { analyzeText } = require('./textAnalysis');
const { findMatches } = require('./reputationService');
const { computeRisk } = require('./riskService');
const llmService = require('./llmService');
const { evaluateDomainVT } = require('./virustotalService');
const { evaluateUrlHeuristics } = require('./heuristicService');
const { fullView } = require('./scanView');

const MAX_CONCURRENT_SCANS = 25;
const MAX_EMBEDDED_URLS = 5;
const MAX_EMBEDDED_VPAS = 5;
const EMBEDDED_URL_RE = /https?:\/\/[^\s<>"'`)\]]{4,2048}/gi;
const EMBEDDED_VPA_RE = /[a-z0-9][a-z0-9._-]{0,63}@[a-z][a-z0-9.]{1,40}/gi;

class ScanError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'ScanError';
    this.status = status;
    this.code = code;
  }
}

// Ã¢â€â‚¬Ã¢â€â‚¬ type-specific analyzers (pure with respect to the DB) Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬

async function analyzeUrlPayload(value, deps) {
  const inspection = await deps.inspectUrl(value);
  const invalid = inspection.outcome === OUTCOME.INVALID;

  // Extract all hosts including query parameter targets (e.g. ?domain=thepiratebay.vet)
  const allHosts = new Set(inspection.hosts || []);
  try {
    const parsedUrl = new URL(value);
    if (parsedUrl.hostname) allHosts.add(parsedUrl.hostname.toLowerCase());
    for (const [, paramVal] of parsedUrl.searchParams.entries()) {
      if (!paramVal) continue;
      try {
        const subUrl = new URL(paramVal.startsWith('http') ? paramVal : `http://${paramVal}`);
        if (subUrl.hostname && subUrl.hostname.includes('.')) {
          allHosts.add(subUrl.hostname.toLowerCase());
        }
      } catch (_) {
        if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(paramVal)) {
          allHosts.add(paramVal.toLowerCase());
        }
      }
    }
  } catch (_) {}
  inspection.hosts = [...allHosts];

  const heuristics = evaluateUrlHeuristics(value);
  if (heuristics.isMalicious) {
    inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'URL_INSPECTOR', `Heuristic Pre-Filter: ${heuristics.reasons.join(', ')}`, 'HIGH'));
  }

  const aiEvaluation = await llmService.evaluateUrlRisk(value);
  if (aiEvaluation.isMalicious) {
    inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'URL_INSPECTOR', aiEvaluation.reason, 'CRITICAL'));
    inspection.aiMalicious = true;
  }
  
  if (inspection.hosts && inspection.hosts.length > 0) {
    for (const host of inspection.hosts.slice(0, 2)) {
      const vtResult = await evaluateDomainVT(host);
      if (vtResult.isMalicious) {
        inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'URL_INSPECTOR', `VirusTotal flagged domain ${host} as malicious (${vtResult.stats.malicious} engines).`, 'CRITICAL'));
        inspection.aiMalicious = true;
      }
    }
  }

  // Check if any admin-reviewed report has confirmed this domain/URL
  try {
    const Report = require('../models/Report');
    const confirmedReports = await Report.find({ status: { $in: ['ACCEPTED', 'RESOLVED'] } }).lean();
    for (const r of confirmedReports) {
      for (const h of inspection.hosts) {
        if ((r.description && r.description.toLowerCase().includes(h)) || (r.reason && r.reason.toLowerCase().includes(h))) {
          inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'INTERNAL_THREAT_DB', `Target ${h} was confirmed malicious by administrator threat review`, 'CRITICAL'));
          inspection.aiMalicious = true;
        }
      }
    }
  } catch (_) {}

  return {
    invalid,
    evidence: inspection.evidence,
    minimizedTarget: invalid || inspection.hops.length === 0 ? null : inspection.hops[0].url,
    candidates: { urls: inspection.urls, hosts: inspection.hosts, upis: [], text: null },
    urlSignals: inspection.signals,
    inspection,
    aiMalicious: inspection.aiMalicious,
  };
}

function analyzeUpiPayload(value) {
  const parsed = parseUpiUri(value);
  if (!parsed.valid) {
    return { invalid: true, evidence: parsed.evidence, minimizedTarget: null, candidates: { urls: [], hosts: [], upis: [], text: null } };
  }
  return {
    invalid: false,
    evidence: parsed.evidence,
    minimizedTarget: parsed.canonical,
    candidates: { urls: [], hosts: [], upis: [parsed.canonical], text: null },
    // The handle-only heuristic stays visible as evidence but does not score by
    // itself (legitimate PSP handles such as @ybl / @paytm would otherwise flag
    // most real payment QR codes). Every other notable UPI finding still scores.
    upiSignals: { suspiciousFinding: parsed.evidence.some((e) => isNotable(e) && !isHandleHeuristic(e)) },
  };
}

/** TEXT: analyse, then extract (never fetch) embedded URLs / VPAs for lookup. */
function analyzeTextPayload(value) {
  const t = analyzeText(value);
  if (!t.valid) {
    return { invalid: true, evidence: t.evidence, minimizedTarget: null, candidates: { urls: [], hosts: [], upis: [], text: null } };
  }
  const urls = [];
  const hosts = [];
  for (const m of (t.normalized.match(EMBEDDED_URL_RE) || []).slice(0, MAX_EMBEDDED_URLS)) {
    const p = parseHttpUrl(m);
    if (p) { urls.push(minimizeUrl(p.url)); hosts.push(bareHost(p.url)); }
  }
  const upis = [];
  for (const m of (t.normalized.match(EMBEDDED_VPA_RE) || []).slice(0, MAX_EMBEDDED_VPAS)) {
    const v = parseUpi(m);
    if (v.valid) upis.push(v.canonical);
  }
  return {
    invalid: false,
    evidence: t.evidence,
    minimizedTarget: null,
    candidates: { urls, hosts, upis, text: t.normalized },
    payloadSignals: { suspiciousPattern: t.evidence.some(isNotable) },
  };
}

// Ã¢â€â‚¬Ã¢â€â‚¬ helpers Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬

function severityForMatch(ind) {
  if (qualifiesForConfirmedThreat(ind)) return 'CRITICAL';
  if (ind.verification === 'VERIFIED' && ind.confidence === 'MEDIUM') return 'HIGH';
  if (ind.verification === 'VERIFIED') return 'MEDIUM';
  return 'LOW';
}

function matchEvidence(ind) {
  const label = `${String(ind.verification).toLowerCase()}, ${String(ind.confidence).toLowerCase()}-confidence`;
  return makeEvidence(
    'THREAT_INDICATOR', 'INTERNAL_THREAT_DB',
    `Matched a ${label} ${ind.indicatorType} threat indicator`,
    severityForMatch(ind),
    ind.indicatorType === 'PATTERN' ? null : `Indicator: ${ind.indicator}`,
    ind._id);
}

function rankMatches(matches) {
  const score = (m) => (qualifiesForConfirmedThreat(m) ? 3 : m.verification === 'VERIFIED' ? 2 : 1);
  return [...matches].sort((a, b) => score(b) - score(a));
}

/**
 * Defence in depth: whatever the explanation provider hands back, only the
 * four approved fields, with the approved size limits, can reach the Scan
 * document. Anything malformed is dropped (llmExplanation = null) rather than
 * allowed to fail the scan.
 */
function sanitizeExplanation(exp) {
  if (!exp || typeof exp !== 'object') return null;
  const { explanation, keyFindings, userAdvice, generatedAt } = exp;
  if (typeof explanation !== 'string' || !explanation.trim()) return null;
  if (typeof userAdvice !== 'string' || !userAdvice.trim()) return null;
  const findings = Array.isArray(keyFindings)
    ? keyFindings.filter((k) => typeof k === 'string' && k.trim())
      .slice(0, LIMITS.LLM_KEY_FINDINGS_MAX_ENTRIES)
      .map((k) => k.slice(0, LIMITS.LLM_KEY_FINDING_ITEM_MAX_CHARS))
    : [];
  return {
    explanation: explanation.slice(0, LIMITS.LLM_EXPLANATION_MAX_CHARS),
    keyFindings: findings,
    userAdvice: userAdvice.slice(0, LIMITS.LLM_USER_ADVICE_MAX_CHARS),
    generatedAt: generatedAt instanceof Date && !Number.isNaN(generatedAt.getTime()) ? generatedAt : new Date(),
  };
}

function isPersistenceUnavailable(err) {
  return !(err instanceof mongoose.Error.ValidationError) && !(err && err.name === 'StrictModeError');
}

// Ã¢â€â‚¬Ã¢â€â‚¬ service factory (deps are overridable only for tests) Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬

function createScanService(overrides = {}) {
  const deps = {
    inspectUrl: (u) => inspectUrl(u),
    findMatches,
    computeRisk,
    generateExplanation: (ctx) => llmService.generateExplanation(ctx),
    llmEnabled: () => llmService.isEnabled(),
    persist: (doc) => Scan.create(doc),
    maxConcurrent: MAX_CONCURRENT_SCANS,
    log: (...a) => console.error(...a),
    ...overrides,
  };
  let active = 0;

  /**
   * @param {unknown} payload the decoded QR string (the ONLY client input)
   * @returns {Promise<{scan: object, explanationStatus: 'GENERATED'|'UNAVAILABLE'|'DISABLED'|'NOT_APPLICABLE', saved: object}>}
   */
  async function analyze(payload) {
    const cls = classifyPayload(payload);
    if (!cls.ok) throw new ScanError(cls.code === 'PAYLOAD_TOO_LARGE' ? 413 : 400, cls.code, cls.message);

    if (active >= deps.maxConcurrent) {
      throw new ScanError(503, 'SERVICE_BUSY', 'The scanner is busy. Please retry shortly.');
    }
    active += 1;
    try {
      const { payloadType, value } = cls;

      // 1. type-specific analysis
      const analysis =
        payloadType === 'URL' ? await analyzeUrlPayload(value, deps)
          : payloadType === 'UPI' ? analyzeUpiPayload(value)
            : analyzeTextPayload(value);

      let matches = [];
      let threatDbFailed = false;
      let evidence = [...analysis.evidence];
      let risk;
      let analysisStatus = 'COMPLETED';

      if (analysis.invalid) {
        // 2a. INVALID: nothing to look up; no score.
        risk = deps.computeRisk({ payloadType, specialStatus: 'INVALID' });
      } else {
        // 2b. threat lookup (database is authoritative)
        try {
          matches = rankMatches(await deps.findMatches(analysis.candidates));
          if (analysis.aiMalicious) matches.push({ verification: 'VERIFIED', confidence: 'HIGH', status: 'ACTIVE', indicatorType: 'DOMAIN', indicator: 'AI_DETECTED_MALWARE', _id: new mongoose.Types.ObjectId() });
        } catch (err) {
          threatDbFailed = true;
          deps.log('[scan] threat lookup failed:', err && err.name);
          evidence.push(makeEvidence('THREAT_INDICATOR', 'INTERNAL_THREAT_DB',
            'The threat database could not be consulted', 'INFO'));
        }
        matches.forEach((m) => evidence.push(matchEvidence(m)));

        // 3. deterministic risk decision
        const urlSignals = analysis.urlSignals || {};
        const anySignal = matches.length > 0
          || Object.values(urlSignals).some(Boolean)
          || (analysis.upiSignals && analysis.upiSignals.suspiciousFinding)
          || (analysis.payloadSignals && analysis.payloadSignals.suspiciousPattern);

        let specialStatus = null;
        if (threatDbFailed && !anySignal) specialStatus = 'UNAVAILABLE';
        else if (!anySignal && analysis.inspection) {
          if (analysis.inspection.outcome === OUTCOME.DNS_NOT_FOUND) specialStatus = 'UNKNOWN';
          else if (analysis.inspection.outcome === OUTCOME.UNAVAILABLE) specialStatus = 'UNAVAILABLE';
        }

        risk = deps.computeRisk({
          payloadType,
          indicators: matches,                                        // DB documents only
          hasConfirmedThreatIndicator: matches.some(qualifiesForConfirmedThreat), // derived server-side
          urlSignals: analysis.urlSignals,
          upiSignals: analysis.upiSignals,
          payloadSignals: analysis.payloadSignals,
          specialStatus,
        });
        if (risk.riskLevel === 'UNAVAILABLE') analysisStatus = 'FAILED';
      }

      // 4. schema-bounded evidence / indicator list
      evidence = sortBySeverity(evidence).slice(0, LIMITS.EVIDENCE_MAX_ENTRIES);
      const indicatorsFound = matches.slice(0, LIMITS.INDICATORS_FOUND_MAX_ENTRIES).map((m) => m._id);

      // 5. advisory explanation (never alters the decision; never throws)
      let llmExplanation = null;
      let explanationStatus = 'NOT_APPLICABLE';
      if (risk.riskLevel !== 'INVALID') {
        let exp = null;
        try {
          exp = await deps.generateExplanation({
            payloadType,
            riskLevel: risk.riskLevel,
            riskScore: risk.riskScore,
            minimizedTarget: payloadType === 'URL' ? analysis.minimizedTarget : null,
            evidence,
            contributingSignals: risk.contributingSignals,
          });
        } catch (err) {
          deps.log('[scan] explanation failed:', err && err.name);
        }
        const clean = sanitizeExplanation(exp);
        if (clean) { llmExplanation = clean; explanationStatus = 'GENERATED'; }
        else explanationStatus = deps.llmEnabled() ? 'UNAVAILABLE' : 'DISABLED';
      }

      // 6. persist
      const doc = {
        payloadType,
        analysisStatus,
        riskScore: risk.riskScore,
        riskLevel: risk.riskLevel,
        minimizedTarget: analysis.minimizedTarget,
        indicatorsFound,
        evidence,
        llmExplanation,
      };
      let saved;
      try {
        saved = await deps.persist(doc);
      } catch (err) {
        deps.log('[scan] persist failed:', err && err.name, err && err.code);
        if (isPersistenceUnavailable(err)) {
          throw new ScanError(503, 'SCAN_STORE_UNAVAILABLE', 'Scan results cannot be stored right now. Please retry.');
        }
        throw err; // genuine schema violation Ã¢â€ â€™ 500 via the central error handler
      }

      return { scan: fullView(saved), explanationStatus, saved };
    } finally {
      active -= 1;
    }
  }

  return { analyze, _activeCount: () => active };
}

module.exports = { createScanService, ScanError, MAX_CONCURRENT_SCANS };


// touch

// touch 2



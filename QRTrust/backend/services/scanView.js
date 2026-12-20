'use strict';

/**
 * Response mappers. Persisted Scan documents are never returned raw.
 *
 *  - full view   : returned to the submitter of the scan (analyze response)
 *                  and to authenticated ADMINs.
 *  - public view : returned by the anonymous GET /api/scan/:id. Scan ids are
 *                  not secret (ObjectIds are partly predictable), so this view
 *                  omits indicator ids and evidence `details`, reduces a URL
 *                  target to its origin and masks a UPI target.
 */

function iso(d) {
  return d instanceof Date ? d.toISOString() : (d ? new Date(d).toISOString() : null);
}

function fullView(scan) {
  const o = typeof scan.toObject === 'function' ? scan.toObject() : scan;
  return {
    id: String(o._id),
    payloadType: o.payloadType,
    analysisStatus: o.analysisStatus,
    riskScore: o.riskScore === undefined ? null : o.riskScore,
    riskLevel: o.riskLevel,
    minimizedTarget: o.minimizedTarget || null,
    indicatorsFound: (o.indicatorsFound || []).map(String),
    evidence: (o.evidence || []).map((e) => ({
      type: e.type,
      source: e.source,
      indicatorId: e.indicatorId ? String(e.indicatorId) : null,
      finding: e.finding,
      severity: e.severity,
      ...(e.details ? { details: e.details } : {}),
    })),
    llmExplanation: o.llmExplanation
      ? {
        explanation: o.llmExplanation.explanation,
        keyFindings: o.llmExplanation.keyFindings || [],
        userAdvice: o.llmExplanation.userAdvice,
        generatedAt: iso(o.llmExplanation.generatedAt),
      }
      : null,
    createdAt: iso(o.createdAt),
  };
}

function maskUpi(vpa) {
  const at = vpa.indexOf('@');
  if (at < 1) return null;
  const local = vpa.slice(0, at);
  const handle = vpa.slice(at + 1);
  return `${local.slice(0, Math.min(2, local.length))}***@${handle}`;
}

function publicTarget(o) {
  if (!o.minimizedTarget) return null;
  if (o.payloadType === 'URL') {
    try { return new URL(o.minimizedTarget).origin; } catch (_) { return null; }
  }
  if (o.payloadType === 'UPI') return maskUpi(o.minimizedTarget);
  return null;
}

function publicView(scan) {
  const o = typeof scan.toObject === 'function' ? scan.toObject() : scan;
  const f = fullView(o);
  return {
    id: f.id,
    payloadType: f.payloadType,
    analysisStatus: f.analysisStatus,
    riskScore: f.riskScore,
    riskLevel: f.riskLevel,
    target: publicTarget(o),
    evidence: f.evidence.map(({ type, source, finding, severity }) => ({ type, source, finding, severity })),
    llmExplanation: f.llmExplanation,
    createdAt: f.createdAt,
  };
}

module.exports = { fullView, publicView, maskUpi };

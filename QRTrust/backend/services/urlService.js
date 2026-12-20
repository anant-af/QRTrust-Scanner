'use strict';

/**
 * URL Inspector — safe, bounded, deterministic inspection of a URL destination.
 *
 * For every hop (the initial URL and each redirect target) the inspector:
 *   1. parses the URL (http/https only), strips any userinfo (and flags it),
 *   2. refuses non-standard ports (only 80 / 443 are ever contacted),
 *   3. resolves the hostname itself (all A/AAAA records),
 *   4. classifies EVERY resolved address with the public-unicast SSRF
 *      classifier (ipaddr.js based); if ANY address is not public the hop is
 *      blocked and NO connection is made,
 *   5. connects to a validated IP address directly (DNS pinning). The hostname
 *      is never re-resolved by the HTTP stack, so a DNS-rebinding answer given
 *      after validation cannot redirect the connection. TLS SNI and
 *      certificate verification still use the original hostname,
 *   6. enforces: response headers <= 16 KB, decompressed body <= 50 KB
 *      (raw <= 64 KB), 3000 ms inactivity, hard per-hop and total deadlines,
 *   7. follows redirects (max 7) and re-runs steps 1-6 for every target.
 *
 * Network properties: TLS verification is always on (never disabled), no
 * proxy is used (a fresh non-keepalive agent per request, env proxies are not
 * consulted), `Connection: close`, no cookies, no credentials sent.
 *
 * The inspector NEVER throws for destination problems; it returns a result
 * object. Only programmer errors (bad arguments) can throw.
 *
 * Persisted / returned URLs are minimized to origin + pathname. The full URL
 * (with query) is used only in memory to make the request itself.
 *
 * Test seams (`deps`): lookup, classify, request, allowedPorts, limits.
 * Production callers pass nothing and get the strict defaults.
 */

const dns = require('node:dns');
const http = require('node:http');
const https = require('node:https');
const zlib = require('node:zlib');
const ipaddr = require('ipaddr.js');

const { classifyIp } = require('./ssrfDetector');
const { NETWORK_LIMITS } = require('../middleware/validationMiddleware');
const { makeEvidence } = require('./evidence');

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const SUPPORTED_ENCODINGS = new Set(['gzip', 'x-gzip', 'deflate', 'br', 'identity', '']);
const MAX_CONNECT_ATTEMPTS = 3;

const OUTCOME = Object.freeze({
  COMPLETED: 'COMPLETED',       // final destination reached (any HTTP status)
  NOT_FETCHED: 'NOT_FETCHED',   // refused by policy (e.g. non-standard port)
  BLOCKED: 'BLOCKED',           // SSRF: a hop resolved to a non-public address
  DNS_NOT_FOUND: 'DNS_NOT_FOUND',
  UNAVAILABLE: 'UNAVAILABLE',   // could not complete (timeout / connect failure / DNS failure)
  INVALID: 'INVALID',           // input is not an http(s) URL
});

// ── URL helpers ───────────────────────────────────────────────────────────────

/** origin + pathname — the only URL form that is ever stored or reported. */
function minimizeUrl(u) {
  return u.origin + u.pathname;
}

function bareHost(u) {
  const h = u.hostname;
  return h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
}

function isIpLiteral(host) {
  return ipaddr.isValid(host);
}

function effectivePort(u) {
  if (u.port) return Number(u.port);
  return u.protocol === 'https:' ? 443 : 80;
}

/** Parse http(s) URL. Returns { url, hadCredentials } or null. Never throws. */
function parseHttpUrl(raw, base) {
  let u;
  try {
    u = base ? new URL(raw, base) : new URL(raw);
  } catch (_) {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (!u.hostname) return null;
  const hadCredentials = u.username !== '' || u.password !== '';
  if (hadCredentials) {
    u.username = '';
    u.password = '';
  }
  u.hash = '';
  return { url: u, hadCredentials };
}

// ── DNS ───────────────────────────────────────────────────────────────────────

function withTimeout(promise, ms, label) {
  let t;
  const timeout = new Promise((_, reject) => {
    t = setTimeout(() => {
      const e = new Error(`${label} timed out`);
      e.code = 'ETIMEOUT';
      reject(e);
    }, ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(t));
}

const defaultLookup = (host) => dns.promises.lookup(host, { all: true, verbatim: true });

// ── Single HTTP hop ───────────────────────────────────────────────────────────

const TLS_ERROR_RE = /CERT|SSL|TLS|SELF_SIGNED|ALTNAME|UNABLE_TO_VERIFY|ERR_TLS/i;

/**
 * Perform one GET against a pinned, already-validated IP. Never rejects.
 *
 * @returns {Promise<
 *   {kind:'redirect', status:number, location:string|null, locationTooLong?:boolean} |
 *   {kind:'final', status:number, bytes:number} |
 *   {kind:'limit', which:'HEADERS'|'BODY'} |
 *   {kind:'error', category:'TLS'|'CONNECT'|'TIMEOUT'|'PROTOCOL', code:string}
 * >}
 */
function fetchHop(url, address, family, deps, remainingMs) {
  return new Promise((resolve) => {
    const isHttps = url.protocol === 'https:';
    const limits = deps.limits;
    let settled = false;
    let req = null;
    let res = null;
    let decomp = null;
    const timers = [];

    const finish = (result) => {
      if (settled) return;
      settled = true;
      timers.forEach(clearTimeout);
      try { if (decomp) decomp.destroy(); } catch (_) { /* ignore */ }
      try { if (res) res.destroy(); } catch (_) { /* ignore */ }
      try { if (req) req.destroy(); } catch (_) { /* ignore */ }
      resolve(result);
    };

    const hardMs = Math.max(1, Math.min(limits.HOP_TOTAL_TIMEOUT_MS, remainingMs));
    timers.push(setTimeout(() => finish({ kind: 'error', category: 'TIMEOUT', code: 'HOP_DEADLINE' }), hardMs));

    const defaultPort = isHttps ? 443 : 80;
    const port = effectivePort(url);
    const options = {
      method: 'GET',
      host: address,           // pinned, validated IP — hostname is NOT re-resolved
      family,
      port,
      path: url.pathname + url.search,
      agent: false,            // fresh non-keepalive agent; no env proxy, no pooling
      maxHeaderSize: limits.MAX_RESPONSE_HEADERS_BYTES,
      headers: {
        Host: port === defaultPort ? url.hostname : `${url.hostname}:${port}`,
        'User-Agent': 'QRTrust-Inspector/1.0',
        Accept: '*/*',
        'Accept-Encoding': 'gzip, deflate, br',
        Connection: 'close',
      },
    };
    if (isHttps) {
      options.servername = isIpLiteral(bareHost(url)) ? undefined : bareHost(url);
      options.rejectUnauthorized = true;   // TLS verification is never disabled
      options.minVersion = 'TLSv1.2';
    }

    try {
      req = deps.request(isHttps, options, (response) => {
        res = response;
        const status = response.statusCode || 0;

        if (REDIRECT_STATUSES.has(status)) {
          const loc = response.headers.location;
          if (typeof loc !== 'string' || loc.length === 0) {
            return finish({ kind: 'redirect', status, location: null });
          }
          if (Buffer.byteLength(loc) > limits.MAX_LOCATION_BYTES) {
            return finish({ kind: 'redirect', status, location: null, locationTooLong: true });
          }
          return finish({ kind: 'redirect', status, location: loc });
        }

        // Final response: drain a bounded amount of (decompressed) body.
        const encoding = String(response.headers['content-encoding'] || '').trim().toLowerCase();
        if (!SUPPORTED_ENCODINGS.has(encoding)) {
          return finish({ kind: 'final', status, bytes: 0 });
        }

        let rawBytes = 0;
        let outBytes = 0;
        const onOut = (chunk) => {
          outBytes += chunk.length;
          if (outBytes > limits.MAX_RESPONSE_BODY_BYTES) finish({ kind: 'limit', which: 'BODY' });
        };

        let sink;
        if (encoding === 'gzip' || encoding === 'x-gzip') sink = zlib.createGunzip({ chunkSize: 4096 });
        else if (encoding === 'deflate') sink = zlib.createInflate({ chunkSize: 4096 });
        else if (encoding === 'br') sink = zlib.createBrotliDecompress({ chunkSize: 4096 });
        else sink = null;

        response.on('data', (chunk) => {
          rawBytes += chunk.length;
          if (rawBytes > limits.MAX_RAW_BODY_BYTES) return finish({ kind: 'limit', which: 'BODY' });
          if (!sink) return onOut(chunk);
          sink.write(chunk);
        });
        response.on('end', () => {
          if (sink) sink.end(); else finish({ kind: 'final', status, bytes: outBytes });
        });
        response.on('error', (e) => finish({ kind: 'error', category: 'CONNECT', code: e.code || 'RESPONSE_ERROR' }));
        response.on('aborted', () => finish({ kind: 'error', category: 'CONNECT', code: 'ABORTED' }));
        if (sink) {
          sink.on('data', onOut);
          sink.on('end', () => finish({ kind: 'final', status, bytes: outBytes }));
          sink.on('error', () => finish({ kind: 'error', category: 'PROTOCOL', code: 'BAD_ENCODING' }));
        }
      });
    } catch (e) {
      return finish({ kind: 'error', category: 'PROTOCOL', code: e.code || 'REQUEST_SETUP' });
    }

    req.setTimeout(limits.HOP_INACTIVITY_TIMEOUT_MS, () => finish({ kind: 'error', category: 'TIMEOUT', code: 'INACTIVITY' }));
    req.on('error', (e) => {
      const code = e.code || e.name || 'ERROR';
      if (code === 'HPE_HEADER_OVERFLOW') return finish({ kind: 'limit', which: 'HEADERS' });
      if (TLS_ERROR_RE.test(String(code)) || TLS_ERROR_RE.test(String(e.message))) {
        return finish({ kind: 'error', category: 'TLS', code });
      }
      if (String(code).startsWith('HPE_')) return finish({ kind: 'error', category: 'PROTOCOL', code });
      return finish({ kind: 'error', category: 'CONNECT', code });
    });
    req.end();
  });
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * @typedef {Object} InspectionResult
 * @property {string} outcome                 one of OUTCOME
 * @property {string|null} finalUrl           minimized final URL (origin+pathname) or null
 * @property {Array<{url:string,host:string,httpStatus:number|null}>} hops   minimized
 * @property {number} redirectCount
 * @property {{ssrf:boolean,dangerousRedirect:boolean,multipleSuspiciousRedirects:boolean,securityAnomaly:boolean}} signals
 * @property {Array} evidence                 schema-valid evidence items
 * @property {string[]} hosts                 distinct hostnames visited (for threat lookup)
 * @property {string[]} urls                  distinct minimized URLs visited (for threat lookup)
 */

/**
 * Inspect a URL. Never throws for destination problems.
 *
 * @param {string} rawUrl
 * @param {object} [deps]  test seams; production uses strict defaults
 * @returns {Promise<InspectionResult>}
 */
async function inspectUrl(rawUrl, deps = {}) {
  const d = {
    lookup: deps.lookup || defaultLookup,
    classify: deps.classify || classifyIp,
    request: deps.request || ((isHttps, opts, cb) => (isHttps ? https : http).request(opts, cb)),
    allowedPorts: deps.allowedPorts === undefined ? NETWORK_LIMITS.ALLOWED_PORTS : deps.allowedPorts,
    limits: { ...NETWORK_LIMITS, ...(deps.limits || {}) },
  };

  const result = {
    outcome: OUTCOME.COMPLETED,
    finalUrl: null,
    hops: [],
    redirectCount: 0,
    signals: { ssrf: false, dangerousRedirect: false, multipleSuspiciousRedirects: false, securityAnomaly: false },
    evidence: [],
    hosts: [],
    urls: [],
  };
  const ev = (type, source, finding, severity, details) =>
    result.evidence.push(makeEvidence(type, source, finding, severity, details));
  const anomaly = (finding, severity, details) => {
    result.signals.securityAnomaly = true;
    ev('URL_SECURITY', 'URL_INSPECTOR', finding, severity, details);
  };
  const addHost = (h) => { if (h && !result.hosts.includes(h)) result.hosts.push(h); };
  const addUrl = (u) => { if (u && !result.urls.includes(u)) result.urls.push(u); };

  const first = typeof rawUrl === 'string' ? parseHttpUrl(rawUrl) : null;
  if (!first) {
    result.outcome = OUTCOME.INVALID;
    ev('URL_SECURITY', 'URL_INSPECTOR', 'Payload is not a valid http(s) URL', 'HIGH');
    return result;
  }

  const startedAt = Date.now();
  const visited = new Set();
  let current = first;
  let crossHostRedirects = 0;
  let suspiciousRedirects = 0;

  // Static anomalies on the initial URL.
  if (first.hadCredentials) {
    anomaly('URL contains embedded credentials (user:password@) which were ignored', 'HIGH',
      'Embedded credentials are commonly used to disguise the real destination host.');
  }
  if (first.url.protocol === 'http:') {
    ev('URL_SECURITY', 'URL_INSPECTOR', 'URL uses unencrypted HTTP', 'LOW');
  }
  if (isIpLiteral(bareHost(first.url))) {
    anomaly('URL host is a raw IP address', 'MEDIUM');
  }
  if (bareHost(first.url).split('.').some((l) => l.startsWith('xn--'))) {
    anomaly('URL host uses internationalized (punycode) labels', 'MEDIUM',
      'Look-alike (homograph) domains often use punycode.');
  }
  if (rawUrl.length > 2048) {
    anomaly('URL is unusually long', 'LOW');
  }

  for (let hopIndex = 0; hopIndex <= d.limits.MAX_REDIRECTS; hopIndex += 1) {
    const u = current.url;
    const host = bareHost(u);
    const min = minimizeUrl(u);
    const hop = { url: min, host, httpStatus: null };
    result.hops.push(hop);
    addHost(host);
    addUrl(min);

    const remaining = d.limits.TOTAL_TIMEOUT_MS - (Date.now() - startedAt);
    if (remaining <= 0) {
      result.outcome = OUTCOME.UNAVAILABLE;
      ev('URL_SECURITY', 'URL_INSPECTOR', 'Inspection exceeded the total time limit and was stopped', 'MEDIUM');
      return finalize(result);
    }

    // ── port policy ──────────────────────────────────────────────────────────
    const port = effectivePort(u);
    if (d.allowedPorts && d.allowedPorts[u.protocol] !== port) {
      result.outcome = OUTCOME.NOT_FETCHED;
      anomaly('Destination uses a non-standard port; it was not contacted', 'MEDIUM',
        `Only ports 80 (http) and 443 (https) are inspected. Host: ${host}`);
      return finalize(result);
    }

    // ── resolve + validate every address ─────────────────────────────────────
    let addresses;
    if (isIpLiteral(host)) {
      addresses = [{ address: host, family: host.includes(':') ? 6 : 4 }];
    } else {
      try {
        addresses = await withTimeout(Promise.resolve(d.lookup(host)), Math.min(d.limits.HOP_INACTIVITY_TIMEOUT_MS * 2, remaining), 'DNS');
      } catch (e) {
        const notFound = e && (e.code === 'ENOTFOUND' || e.code === 'ENODATA');
        result.outcome = notFound ? OUTCOME.DNS_NOT_FOUND : OUTCOME.UNAVAILABLE;
        ev('URL_SECURITY', 'URL_INSPECTOR',
          notFound ? 'Host name does not resolve' : 'DNS resolution failed or timed out',
          notFound ? 'LOW' : 'INFO', `Host: ${host}`);
        return finalize(result);
      }
    }
    if (!Array.isArray(addresses) || addresses.length === 0) {
      result.outcome = OUTCOME.DNS_NOT_FOUND;
      ev('URL_SECURITY', 'URL_INSPECTOR', 'Host name does not resolve', 'LOW', `Host: ${host}`);
      return finalize(result);
    }

    const verdicts = addresses.map((a) => d.classify(a.address));
    const bad = verdicts.find((v) => !v.safe);
    if (bad) {
      result.outcome = OUTCOME.BLOCKED;
      result.signals.ssrf = true;
      ev('URL_SECURITY', 'URL_INSPECTOR',
        'Destination resolves to a private, loopback or reserved network address; it was not contacted',
        'CRITICAL', `Host: ${host}; category: ${bad.result}${hopIndex > 0 ? '; reached via redirect' : ''}`);
      return finalize(result);
    }

    // ── connect to a validated, pinned address ───────────────────────────────
    let hopResult = null;
    for (const a of addresses.slice(0, MAX_CONNECT_ATTEMPTS)) {
      const left = d.limits.TOTAL_TIMEOUT_MS - (Date.now() - startedAt);
      if (left <= 0) break;
      hopResult = await fetchHop(u, a.address, a.family || (a.address.includes(':') ? 6 : 4), d, left);
      if (!(hopResult.kind === 'error' && hopResult.category === 'CONNECT')) break;
    }
    if (!hopResult) hopResult = { kind: 'error', category: 'TIMEOUT', code: 'TOTAL_DEADLINE' };

    if (hopResult.kind === 'error') {
      if (hopResult.category === 'TLS') {
        result.outcome = OUTCOME.COMPLETED; // destination answered but failed verification
        anomaly('TLS certificate verification failed for the destination', 'HIGH', `Host: ${host}; reason: ${hopResult.code}`);
      } else if (hopResult.category === 'PROTOCOL') {
        result.outcome = OUTCOME.COMPLETED;
        anomaly('Destination returned a malformed HTTP response', 'MEDIUM', `Host: ${host}`);
      } else {
        result.outcome = OUTCOME.UNAVAILABLE;
        ev('URL_SECURITY', 'URL_INSPECTOR',
          hopResult.category === 'TIMEOUT' ? 'Destination timed out' : 'Destination could not be reached',
          'INFO', `Host: ${host}`);
      }
      return finalize(result);
    }

    if (hopResult.kind === 'limit') {
      result.outcome = OUTCOME.COMPLETED;
      anomaly(
        hopResult.which === 'HEADERS'
          ? 'Destination sent oversized response headers; the request was aborted'
          : 'Destination sent an oversized response body; the request was aborted',
        'MEDIUM', `Host: ${host}`);
      return finalize(result);
    }

    hop.httpStatus = hopResult.status;

    if (hopResult.kind === 'final') {
      result.outcome = OUTCOME.COMPLETED;
      return finalize(result);
    }

    // ── redirect ─────────────────────────────────────────────────────────────
    if (!hopResult.location) {
      result.outcome = OUTCOME.COMPLETED;
      anomaly(hopResult.locationTooLong
        ? 'Redirect target is unreasonably long; redirect not followed'
        : 'Redirect response had no usable Location header', 'MEDIUM', `Host: ${host}`);
      return finalize(result);
    }
    if (hopIndex === d.limits.MAX_REDIRECTS) {
      result.outcome = OUTCOME.COMPLETED;
      result.signals.multipleSuspiciousRedirects = true;
      ev('REDIRECT', 'REDIRECT_INSPECTOR',
        `Redirect limit (${d.limits.MAX_REDIRECTS}) exceeded; remaining redirects were not followed`, 'HIGH');
      return finalize(result);
    }

    const next = parseHttpUrl(hopResult.location, u.href);
    if (!next) {
      result.outcome = OUTCOME.COMPLETED;
      result.signals.dangerousRedirect = true;
      ev('REDIRECT', 'REDIRECT_INSPECTOR', 'Redirect points to a non-http(s) or invalid destination', 'HIGH',
        `Redirect from ${host}`);
      return finalize(result);
    }

    result.redirectCount += 1;
    const nextHost = bareHost(next.url);
    if (nextHost !== host) crossHostRedirects += 1;

    let suspicious = false;
    if (u.protocol === 'https:' && next.url.protocol === 'http:') {
      result.signals.dangerousRedirect = true;
      suspicious = true;
      ev('REDIRECT', 'REDIRECT_INSPECTOR', 'Redirect downgrades from HTTPS to HTTP', 'HIGH', `${host} -> ${nextHost}`);
    }
    if (next.hadCredentials) {
      result.signals.dangerousRedirect = true;
      suspicious = true;
      ev('REDIRECT', 'REDIRECT_INSPECTOR', 'Redirect target contains embedded credentials (ignored)', 'HIGH', `${host} -> ${nextHost}`);
    }
    if (isIpLiteral(nextHost) && nextHost !== host) {
      suspicious = true;
      anomaly('Redirect leads to a raw IP address host', 'MEDIUM', `${host} -> redirect target`);
    }
    if (suspicious) suspiciousRedirects += 1;

    const key = next.url.href;
    if (visited.has(key) || key === u.href) {
      result.outcome = OUTCOME.COMPLETED;
      result.signals.multipleSuspiciousRedirects = true;
      ev('REDIRECT', 'REDIRECT_INSPECTOR', 'Redirect loop detected', 'HIGH', `Host: ${host}`);
      return finalize(result);
    }
    visited.add(u.href);
    current = next;
  }

  // Unreachable: loop returns on every branch.
  return finalize(result);

  function finalize(r) {
    const last = r.hops[r.hops.length - 1];
    r.finalUrl = last ? last.url : null;
    if (r.redirectCount > 0) {
      r.evidence.push(makeEvidence(
        'REDIRECT', 'REDIRECT_INSPECTOR',
        `Destination redirected ${r.redirectCount} time(s); final host: ${last ? last.host : 'unknown'}`,
        r.redirectCount >= 3 ? 'MEDIUM' : 'INFO',
        last ? `Final destination (origin + path only): ${last.url}` : null));
    }
    // Several cross-host or otherwise suspicious redirects in one chain.
    if (crossHostRedirects >= 3 || suspiciousRedirects >= 2) r.signals.multipleSuspiciousRedirects = true;
    return r;
  }
}

module.exports = {
  inspectUrl,
  OUTCOME,
  minimizeUrl,
  parseHttpUrl,
  bareHost,
};

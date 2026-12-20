'use strict';

/**
 * SSRF / Private-destination Detector
 *
 * Classifies a resolved IP address as a private, reserved, or public
 * destination. Used by the URL inspector to block SSRF attempts.
 *
 * Supported checks:
 *  - IPv4 loopback          127.0.0.0/8
 *  - IPv4 private           10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
 *  - IPv4 link-local        169.254.0.0/16
 *  - IPv4 reserved/other    0.0.0.0/8, 100.64.0.0/10, 192.0.0.0/24,
 *                           192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24,
 *                           203.0.113.0/24, 224.0.0.0/4 (multicast),
 *                           240.0.0.0/4 (reserved), 255.255.255.255/32
 *  - IPv6 loopback          ::1
 *  - IPv6 link-local        fe80::/10
 *  - IPv6 unique-local      fc00::/7
 *  - IPv6 unspecified       ::
 *  - IPv6 mapped IPv4       ::ffff:0:0/96 — resolved to underlying IPv4
 *  - IPv6 multicast         ff00::/8
 *
 * Credentials in URL:
 *  - Userinfo (user:pass@host) is always rejected.
 *
 * Redirect limits:
 *  - Enforced at the call site (URL inspector). The constant is exported here.
 *
 * @module ssrfDetector
 */

const ipaddr = require('ipaddr.js');
const { NETWORK_LIMITS } = require('../middleware/validationMiddleware');

// ── Result codes ───────────────────────────────────────────────────────────────

const SSRF_RESULT = Object.freeze({
  SAFE:               'SAFE',
  LOOPBACK:           'LOOPBACK',
  PRIVATE:            'PRIVATE',
  LINK_LOCAL:         'LINK_LOCAL',
  RESERVED:           'RESERVED',
  MULTICAST:          'MULTICAST',
  UNSPECIFIED:        'UNSPECIFIED',
  CREDENTIALS_IN_URL: 'CREDENTIALS_IN_URL',
  INVALID_URL:        'INVALID_URL',
  UNSUPPORTED_SCHEME: 'UNSUPPORTED_SCHEME',
});

// ── URL pre-checks (before DNS resolution) ────────────────────────────────────

/**
 * Check a URL string for structural problems that must be rejected regardless
 * of where the host resolves.
 *
 * @param {string} rawUrl
 * @returns {{ safe: boolean, reason: string }}
 */
function checkUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { safe: false, reason: SSRF_RESULT.INVALID_URL };
  }

  let u;
  try {
    u = new URL(rawUrl);
  } catch (_) {
    return { safe: false, reason: SSRF_RESULT.INVALID_URL };
  }

  // Only HTTP(S) is allowed.
  if (!['http:', 'https:'].includes(u.protocol)) {
    return { safe: false, reason: SSRF_RESULT.UNSUPPORTED_SCHEME };
  }

  // Reject credentials in URL.
  if (u.username || u.password) {
    return { safe: false, reason: SSRF_RESULT.CREDENTIALS_IN_URL };
  }

  // Belt-and-suspenders: also detect userinfo via raw string.
  const authorityMatch = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(rawUrl);
  if (authorityMatch && authorityMatch[1].includes('@')) {
    return { safe: false, reason: SSRF_RESULT.CREDENTIALS_IN_URL };
  }

  return { safe: true, reason: null };
}

// ── IPv4 range classification ─────────────────────────────────────────────────

const IPV4_RANGES = [
  { range: '127.0.0.0', prefix: 8,  result: SSRF_RESULT.LOOPBACK   },  // loopback
  { range: '10.0.0.0',  prefix: 8,  result: SSRF_RESULT.PRIVATE    },  // RFC 1918
  { range: '172.16.0.0',prefix: 12, result: SSRF_RESULT.PRIVATE    },  // RFC 1918
  { range: '192.168.0.0',prefix:16, result: SSRF_RESULT.PRIVATE    },  // RFC 1918
  { range: '169.254.0.0',prefix:16, result: SSRF_RESULT.LINK_LOCAL },  // link-local
  { range: '0.0.0.0',   prefix: 8,  result: SSRF_RESULT.RESERVED   },  // "this" network
  { range: '100.64.0.0',prefix: 10, result: SSRF_RESULT.RESERVED   },  // CGNAT
  { range: '192.0.0.0', prefix: 24, result: SSRF_RESULT.RESERVED   },  // IETF protocol
  { range: '192.0.2.0', prefix: 24, result: SSRF_RESULT.RESERVED   },  // TEST-NET-1
  { range: '198.18.0.0',prefix: 15, result: SSRF_RESULT.RESERVED   },  // benchmarking
  { range: '198.51.100.0',prefix:24,result: SSRF_RESULT.RESERVED   },  // TEST-NET-2
  { range: '203.0.113.0',prefix:24, result: SSRF_RESULT.RESERVED   },  // TEST-NET-3
  { range: '224.0.0.0', prefix: 4,  result: SSRF_RESULT.MULTICAST  },  // multicast
  { range: '240.0.0.0', prefix: 4,  result: SSRF_RESULT.RESERVED   },  // reserved
  { range: '255.255.255.255',prefix:32,result:SSRF_RESULT.RESERVED },  // broadcast
].map(({ range, prefix, result }) => ({
  addr:   ipaddr.parse(range),
  prefix,
  result,
}));

// ── IPv6 range classification ─────────────────────────────────────────────────

const IPV6_RANGES = [
  { range: '::1',       prefix: 128, result: SSRF_RESULT.LOOPBACK    },
  { range: '::',        prefix: 128, result: SSRF_RESULT.UNSPECIFIED },
  { range: 'fe80::',    prefix: 10,  result: SSRF_RESULT.LINK_LOCAL  },
  { range: 'fc00::',    prefix: 7,   result: SSRF_RESULT.PRIVATE     },  // unique-local
  { range: 'ff00::',    prefix: 8,   result: SSRF_RESULT.MULTICAST   },
  { range: '::ffff:0:0',prefix: 96,  result: 'IPV4_MAPPED'           },  // special — unwrap
  { range: '::',        prefix: 96,  result: SSRF_RESULT.RESERVED   },  // IPv4-compatible (deprecated, embeds IPv4)
].map(({ range, prefix, result }) => ({
  addr:   ipaddr.parse(range),
  prefix,
  result,
}));

// ── Core classification function ──────────────────────────────────────────────

/**
 * Classify a resolved IP address string.
 *
 * @param {string} ipStr  - dotted-decimal IPv4 or colon-hex IPv6
 * @returns {{ safe: boolean, result: string }}
 */
function classifyIp(ipStr) {
  let addr;
  try {
    addr = ipaddr.parse(ipStr);
  } catch (_) {
    return { safe: false, result: SSRF_RESULT.INVALID_URL };
  }

  if (addr.kind() === 'ipv6') {
    // Unwrap IPv4-mapped IPv6 addresses and re-classify as IPv4.
    if (addr.isIPv4MappedAddress()) {
      return classifyIp(addr.toIPv4Address().toString());
    }

    for (const { addr: rangeAddr, prefix, result } of IPV6_RANGES) {
      if (addr.match(rangeAddr, prefix)) {
        if (result === 'IPV4_MAPPED') {
          // Handled above via isIPv4MappedAddress(); shouldn't reach here.
          return classifyIp(addr.toIPv4Address().toString());
        }
        return { safe: false, result };
      }
    }

    // Public-unicast allowlist (IANA special-purpose registry via ipaddr.js).
    // Anything that is not plain global unicast is refused. This closes
    // transition/embedding ranges that can wrap loopback/private IPv4
    // (NAT64 64:ff9b::/96, 6to4 2002::/16, Teredo 2001::/32) plus
    // documentation 2001:db8::/32, discard 100::/64, deprecated site-local.
    if (addr.range() !== 'unicast') {
      return { safe: false, result: SSRF_RESULT.RESERVED };
    }

    return { safe: true, result: SSRF_RESULT.SAFE };
  }

  // IPv4
  for (const { addr: rangeAddr, prefix, result } of IPV4_RANGES) {
    if (addr.match(rangeAddr, prefix)) {
      return { safe: false, result };
    }
  }

  // Public-unicast allowlist fallback (e.g. 192.88.99.0/24 deprecated 6to4 relay).
  if (addr.range() !== 'unicast') {
    return { safe: false, result: SSRF_RESULT.RESERVED };
  }

  return { safe: true, result: SSRF_RESULT.SAFE };
}

/**
 * Full SSRF check: URL structure + IP classification.
 * In production the URL inspector resolves the hostname to an IP first
 * and passes the resolved IP here. This function is also used in tests
 * with literal IP hostnames.
 *
 * @param {string} rawUrl
 * @param {string|null} resolvedIp  - pass null to skip IP check (URL-only check)
 * @returns {{ safe: boolean, result: string }}
 */
function checkSsrf(rawUrl, resolvedIp) {
  const urlCheck = checkUrl(rawUrl);
  if (!urlCheck.safe) return { safe: false, result: urlCheck.reason };

  if (resolvedIp) {
    return classifyIp(resolvedIp);
  }

  // If no resolved IP provided, still check if the URL host is a literal IP.
  try {
    let host = new URL(rawUrl).hostname;
    // WHATWG URL API wraps IPv6 literals in brackets: '[::1]'. Strip them.
    if (host.startsWith('[') && host.endsWith(']')) {
      host = host.slice(1, -1);
    }
    if (ipaddr.isValid(host)) {
      return classifyIp(host);
    }
  } catch (_) {
    return { safe: false, result: SSRF_RESULT.INVALID_URL };
  }

  return { safe: true, result: SSRF_RESULT.SAFE };
}

module.exports = {
  checkUrl,
  classifyIp,
  checkSsrf,
  SSRF_RESULT,
  // Re-export for callers that need network limits alongside SSRF detection
  NETWORK_LIMITS,
};

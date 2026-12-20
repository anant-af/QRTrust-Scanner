const { makeEvidence } = require('./scanView');

function evaluateUrlHeuristics(url) {
  let isMalicious = false;
  const reasons = [];

  try {
    const parsed = new URL(url);
    const domain = parsed.hostname.toLowerCase();
    const path = parsed.pathname.toLowerCase();

    // 1. IP Address Check
    const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (ipRegex.test(domain)) {
      isMalicious = true;
      reasons.push('Domain is a raw IP address (common in phishing)');
    }

    // 2. "@" Symbol Check
    if (url.includes('@')) {
      isMalicious = true;
      reasons.push('URL contains "@" symbol (Basic Auth spoofing)');
    }

    // 3. Excessive URL Depth
    const segments = path.split('/').filter(s => s.length > 0);
    if (segments.length > 4) {
      isMalicious = true;
      reasons.push('Unusually deep URL path structure');
    }

    // 4. Multiple Redirects in path (//)
    if (path.includes('//')) {
      isMalicious = true;
      reasons.push('URL contains double slashes in path (open redirect risk)');
    }

    // 5. URL Shorteners
    const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly'];
    if (shorteners.some(s => domain.includes(s))) {
      isMalicious = true;
      reasons.push('URL uses a known shortener service to obscure the destination');
    }

    // 6. Hyphen stuffing
    const hyphens = (domain.match(/-/g) || []).length;
    if (hyphens >= 3) {
      isMalicious = true;
      reasons.push('Domain contains 3 or more hyphens (typosquatting indicator)');
    }

    // 7. Cloaking / Open Redirect / Domain parameter
    for (const [key, val] of parsed.searchParams.entries()) {
      if (['domain', 'url', 'target', 'dest', 'redirect', 'goto', 'link'].includes(key.toLowerCase())) {
        isMalicious = true;
        reasons.push(`URL uses redirect/cloaking parameter "${key}" to obscure final target "${val}"`);
      }
      if (/pirate|torrent|crack|warez|keygen/i.test(val)) {
        isMalicious = true;
        reasons.push(`URL targets known pirated/malicious keyword in parameter: "${val}"`);
      }
    }

    // 8. Pirated / Torrent / Illicit keywords
    if (/pirate|torrent|crack|warez|keygen/i.test(url)) {
      isMalicious = true;
      reasons.push('URL contains pirated content or illicit distribution signatures');
    }

  } catch (e) {
    isMalicious = true;
    reasons.push('URL is malformed or unable to be parsed');
  }

  return { isMalicious, reasons };
}

module.exports = { evaluateUrlHeuristics };

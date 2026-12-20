'use strict';

/**
 * URL inspector tests. Local HTTP(S) servers on 127.0.0.1 exercise the REAL
 * network code path (sockets, parser, zlib, timers). To reach loopback servers
 * the tests inject (a) a DNS stub that maps fake hostnames to 127.0.0.1 and
 * (b) a permissive address classifier + port policy. Everything about the
 * production defaults (real classifier, ports 80/443 only) is tested separately
 * with a request spy proving that no connection is attempted.
 *
 * tests/fixtures/selfsigned.* is a throw-away TEST-ONLY certificate.
 */

process.env.NODE_ENV = 'test';
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/qrtrust_test_unused';
process.env.JWT_SECRET = 'x'.repeat(48);

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const https = require('node:https');
const zlib = require('node:zlib');
const fs = require('node:fs');
const path = require('node:path');
const { EventEmitter } = require('node:events');

const { inspectUrl, OUTCOME } = require('../services/urlService');
const { NETWORK_LIMITS } = require('../middleware/validationMiddleware');

const LOCAL = {
  lookup: async () => [{ address: '127.0.0.1', family: 4 }],
  classify: () => ({ safe: true, result: 'SAFE' }),
  allowedPorts: null,
};

let server;
let tlsServer;
let port;
let tlsPort;
const seen = []; // requests received by the plain server
let handler = (req, res) => { res.end('ok'); };

before(async () => {
  server = http.createServer((req, res) => {
    seen.push({ url: req.url, headers: req.headers });
    handler(req, res);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;

  tlsServer = https.createServer({
    key: fs.readFileSync(path.join(__dirname, 'fixtures', 'selfsigned.key')),
    cert: fs.readFileSync(path.join(__dirname, 'fixtures', 'selfsigned.crt')),
  }, (req, res) => res.end('secure'));
  await new Promise((r) => tlsServer.listen(0, '127.0.0.1', r));
  tlsPort = tlsServer.address().port;
});

after(async () => {
  server.closeAllConnections?.();
  tlsServer.closeAllConnections?.();
  await new Promise((r) => server.close(r));
  await new Promise((r) => tlsServer.close(r));
});

function setHandler(fn) { seen.length = 0; handler = fn; }
const base = () => `http://good.test:${port}`;

// ── basic behaviour ──────────────────────────────────────────────────────────

test('inspect: simple 200 → COMPLETED, no signals, minimized URLs only', async () => {
  setHandler((req, res) => res.end('hello'));
  const r = await inspectUrl(`${base()}/a/b?token=SECRET#frag`, LOCAL);
  assert.equal(r.outcome, OUTCOME.COMPLETED);
  assert.deepEqual(r.signals, { ssrf: false, dangerousRedirect: false, multipleSuspiciousRedirects: false, securityAnomaly: false });
  assert.equal(r.finalUrl, `${base()}/a/b`);
  assert.equal(r.redirectCount, 0);
  const dump = JSON.stringify(r);
  assert.ok(!dump.includes('SECRET') && !dump.includes('frag') && !dump.includes('token'), 'query/fragment must never be reported');
  // the real request did carry the query (analysis may use the full URL)
  assert.equal(seen[0].url, '/a/b?token=SECRET');
  assert.equal(seen[0].headers.host, `good.test:${port}`);
  assert.equal(seen[0].headers.connection, 'close');
});

test('inspect: embedded credentials are stripped, flagged, and never sent', async () => {
  setHandler((req, res) => res.end('x'));
  const r = await inspectUrl(`http://admin:hunter2@good.test:${port}/p`, LOCAL);
  assert.equal(r.signals.securityAnomaly, true);
  assert.ok(r.evidence.some((e) => /embedded credentials/i.test(e.finding)));
  assert.equal(seen[0].headers.authorization, undefined);
  assert.ok(!JSON.stringify(r).includes('hunter2') && !JSON.stringify(r).includes('admin:'));
});

test('inspect: invalid input → INVALID (no throw)', async () => {
  for (const bad of ['ftp://x.test/', 'javascript:alert(1)', 'not a url', '', null, undefined, 42, 'http://']) {
    const r = await inspectUrl(bad, LOCAL);
    assert.equal(r.outcome, OUTCOME.INVALID, String(bad));
  }
});

// ── SSRF / DNS ───────────────────────────────────────────────────────────────

function spyDeps(addresses, extra = {}) {
  const calls = { lookups: [], requests: 0 };
  return {
    calls,
    deps: {
      lookup: async (h) => { calls.lookups.push(h); return typeof addresses === 'function' ? addresses(h) : addresses; },
      request: () => { calls.requests += 1; throw new Error('network must not be touched'); },
      ...extra,
    },
  };
}

for (const [label, ip] of [
  ['loopback', '127.0.0.1'],
  ['private 10/8', '10.1.2.3'],
  ['private 192.168/16', '192.168.1.1'],
  ['link-local metadata', '169.254.169.254'],
  ['IPv6 loopback', '::1'],
  ['IPv4-mapped loopback', '::ffff:127.0.0.1'],
  ['NAT64 embedding loopback', '64:ff9b::7f00:1'],
  ['6to4 embedding loopback', '2002:7f00:1::'],
  ['IPv4-compatible loopback', '::7f00:1'],
  ['Teredo', '2001::1'],
  ['unique-local', 'fd00::1'],
  ['reserved/documentation', '203.0.113.9'],
]) {
  test(`SSRF: hostname resolving to ${label} is blocked and never contacted`, async () => {
    const { deps, calls } = spyDeps([{ address: ip, family: ip.includes(':') ? 6 : 4 }]);
    const r = await inspectUrl('https://evil.test/login', deps);
    assert.equal(r.outcome, OUTCOME.BLOCKED);
    assert.equal(r.signals.ssrf, true);
    assert.equal(calls.requests, 0);
    assert.ok(r.evidence.some((e) => e.severity === 'CRITICAL'));
    assert.ok(!JSON.stringify(r).includes(ip), 'resolved internal address is not echoed');
  });
}

test('SSRF: ANY non-public address among several answers blocks the host (multi-record rebinding)', async () => {
  const { deps, calls } = spyDeps([
    { address: '8.8.8.8', family: 4 },
    { address: '127.0.0.1', family: 4 },
  ]);
  const r = await inspectUrl('https://rebind.test/', deps);
  assert.equal(r.outcome, OUTCOME.BLOCKED);
  assert.equal(calls.requests, 0);
});

test('SSRF: literal-IP hosts are classified without DNS', async () => {
  for (const u of ['http://127.0.0.1/', 'http://[::1]/', 'http://0x7f.1/', 'http://2130706433/', 'http://169.254.169.254/latest/meta-data/', 'http://[::ffff:7f00:1]/']) {
    const { deps, calls } = spyDeps([{ address: '8.8.8.8', family: 4 }]);
    const r = await inspectUrl(u, deps);
    assert.equal(r.outcome, OUTCOME.BLOCKED, u);
    assert.equal(calls.lookups.length, 0, `no DNS for literal ${u}`);
    assert.equal(calls.requests, 0);
  }
});

test('SSRF: localhost hostname resolves to loopback → blocked with real classifier', async () => {
  const { deps, calls } = spyDeps([{ address: '127.0.0.1', family: 4 }]);
  const r = await inspectUrl('http://localhost/admin', deps);
  assert.equal(r.outcome, OUTCOME.BLOCKED);
  assert.equal(calls.requests, 0);
});

test('DNS pinning: connection goes to the validated IP, hostname is resolved exactly once per hop', async () => {
  setHandler((req, res) => res.end('ok'));
  let lookups = 0;
  const r = await inspectUrl(`${base()}/`, { ...LOCAL, lookup: async () => { lookups += 1; return [{ address: '127.0.0.1', family: 4 }]; } });
  assert.equal(r.outcome, OUTCOME.COMPLETED);
  assert.equal(lookups, 1);
});

test('DNS pinning: request options connect to the IP, not the hostname', async () => {
  let opts;
  const deps = {
    ...LOCAL,
    request: (isHttps, o, cb) => { opts = o; return fakeReq(cb, { status: 200, body: Buffer.from('x') }); },
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    classify: undefined,
  };
  const r = await inspectUrl('https://example.test/p?q=1', deps);
  assert.equal(r.outcome, OUTCOME.COMPLETED);
  assert.equal(opts.host, '93.184.216.34');
  assert.equal(opts.servername, 'example.test');
  assert.equal(opts.headers.Host, 'example.test');
  assert.equal(opts.rejectUnauthorized, true, 'TLS verification stays enabled');
  assert.equal(opts.agent, false, 'no pooled/keep-alive agent, no proxy agent');
  assert.equal(opts.headers.Connection, 'close');
  assert.equal(opts.maxHeaderSize, 16 * 1024);
  assert.equal(opts.minVersion, 'TLSv1.2');
});

test('DNS: NXDOMAIN → DNS_NOT_FOUND; resolver timeout → UNAVAILABLE', async () => {
  const nx = await inspectUrl('http://nope.test/', { lookup: async () => { const e = new Error('x'); e.code = 'ENOTFOUND'; throw e; } });
  assert.equal(nx.outcome, OUTCOME.DNS_NOT_FOUND);
  const slow = await inspectUrl('http://slow.test/', { lookup: async () => { const e = new Error('x'); e.code = 'ESERVFAIL'; throw e; } });
  assert.equal(slow.outcome, OUTCOME.UNAVAILABLE);
});

test('port policy: non-standard ports are not contacted (production defaults)', async () => {
  const { deps, calls } = spyDeps([{ address: '8.8.8.8', family: 4 }], { allowedPorts: undefined });
  for (const u of ['http://example.test:8080/', 'https://example.test:6379/', 'http://example.test:443/', 'https://example.test:80/']) {
    const r = await inspectUrl(u, deps);
    assert.equal(r.outcome, OUTCOME.NOT_FETCHED, u);
    assert.equal(r.signals.securityAnomaly, true);
  }
  assert.equal(calls.requests, 0);
  assert.equal(calls.lookups.length, 0, 'port check happens before DNS');
});

// ── redirects ────────────────────────────────────────────────────────────────

test('redirects: chain followed, each hop reported minimized, final reached', async () => {
  setHandler((req, res) => {
    if (req.url.startsWith('/r1')) { res.writeHead(302, { Location: '/r2?s=1' }); return res.end(); }
    if (req.url.startsWith('/r2')) { res.writeHead(301, { Location: `http://other.test:${port}/final?token=abc` }); return res.end(); }
    return res.end('done');
  });
  const r = await inspectUrl(`${base()}/r1?x=1`, LOCAL);
  assert.equal(r.outcome, OUTCOME.COMPLETED);
  assert.equal(r.redirectCount, 2);
  assert.equal(r.hops.length, 3);
  assert.equal(r.finalUrl, `http://other.test:${port}/final`);
  assert.deepEqual(r.hosts, ['good.test', 'other.test']);
  assert.ok(!JSON.stringify(r).includes('token=abc'));
  assert.equal(seen.find((s) => s.url.startsWith('/final')).headers.host, `other.test:${port}`);
});

test('redirects: EVERY hop is re-validated — redirect to private IP is blocked, second request never made', async () => {
  let requests = 0;
  const deps = {
    lookup: async (h) => (h === 'public.test' ? [{ address: '8.8.8.8', family: 4 }] : [{ address: '10.0.0.5', family: 4 }]),
    request: (isHttps, o, cb) => { requests += 1; return fakeReq(cb, { status: 302, headers: { location: 'http://internal.test/admin' } }); },
  };
  const r = await inspectUrl('http://public.test/', { ...deps, allowedPorts: undefined });
  assert.equal(r.outcome, OUTCOME.BLOCKED);
  assert.equal(r.signals.ssrf, true);
  assert.equal(requests, 1, 'only the public hop was contacted');
  assert.ok(r.evidence.some((e) => /reached via redirect/.test(e.details || '')));
});

test('redirects: redirect to literal metadata IP is blocked without a lookup', async () => {
  let requests = 0;
  const deps = {
    lookup: async () => [{ address: '8.8.8.8', family: 4 }],
    request: (isHttps, o, cb) => { requests += 1; return fakeReq(cb, { status: 307, headers: { location: 'http://169.254.169.254/latest/meta-data/' } }); },
  };
  const r = await inspectUrl('http://public.test/', deps);
  assert.equal(r.outcome, OUTCOME.BLOCKED);
  assert.equal(requests, 1);
});

test('redirects: more than 7 redirects → stops, flagged as multiple suspicious redirects', async () => {
  setHandler((req, res) => {
    const n = Number(req.url.replace('/hop', '')) || 0;
    res.writeHead(302, { Location: `/hop${n + 1}` });
    res.end();
  });
  const r = await inspectUrl(`${base()}/hop0`, LOCAL);
  assert.equal(r.signals.multipleSuspiciousRedirects, true);
  assert.equal(r.redirectCount, NETWORK_LIMITS.MAX_REDIRECTS);
  assert.equal(seen.length, NETWORK_LIMITS.MAX_REDIRECTS + 1, 'exactly 8 requests: initial + 7 redirects');
  assert.ok(r.evidence.some((e) => /limit/i.test(e.finding)));
});

test('redirects: exactly 7 redirects to a final page is allowed', async () => {
  setHandler((req, res) => {
    const n = Number(req.url.replace('/h', '')) || 0;
    if (n < 7) { res.writeHead(302, { Location: `/h${n + 1}` }); return res.end(); }
    return res.end('final');
  });
  const r = await inspectUrl(`${base()}/h0`, LOCAL);
  assert.equal(r.redirectCount, 7);
  assert.equal(r.outcome, OUTCOME.COMPLETED);
  assert.equal(r.signals.multipleSuspiciousRedirects, false);
});

test('redirects: loop detected', async () => {
  setHandler((req, res) => {
    res.writeHead(302, { Location: req.url === '/a' ? '/b' : '/a' });
    res.end();
  });
  const r = await inspectUrl(`${base()}/a`, LOCAL);
  assert.equal(r.signals.multipleSuspiciousRedirects, true);
  assert.ok(r.evidence.some((e) => /loop/i.test(e.finding)));
  assert.ok(seen.length <= 3);
});

test('redirects: non-http(s) targets are dangerous and never followed', async () => {
  for (const loc of ['javascript:alert(1)', 'file:///etc/passwd', 'data:text/html,<script>1</script>', 'gopher://x/']) {
    setHandler((req, res) => { res.writeHead(302, { Location: loc }); res.end(); });
    const r = await inspectUrl(`${base()}/`, LOCAL);
    assert.equal(r.signals.dangerousRedirect, true, loc);
    assert.equal(seen.length, 1);
  }
});

test('redirects: HTTPS→HTTP downgrade and credentialed targets are dangerous', async () => {
  let n = 0;
  const deps = {
    lookup: async () => [{ address: '8.8.8.8', family: 4 }],
    request: (isHttps, o, cb) => {
      n += 1;
      if (n === 1) return fakeReq(cb, { status: 302, headers: { location: 'http://plain.test/x' } });
      return fakeReq(cb, { status: 200, body: Buffer.from('ok') });
    },
  };
  const r = await inspectUrl('https://secure.test/', { ...deps, allowedPorts: undefined });
  assert.equal(r.signals.dangerousRedirect, true);
  assert.ok(r.evidence.some((e) => /downgrade/i.test(e.finding)));

  n = 0;
  const deps2 = { ...deps, request: (isHttps, o, cb) => { n += 1; return n === 1 ? fakeReq(cb, { status: 302, headers: { location: 'https://google.com@evil.test/' } }) : fakeReq(cb, { status: 200, body: Buffer.from('ok') }); } };
  const r2 = await inspectUrl('https://secure.test/', deps2);
  assert.equal(r2.signals.dangerousRedirect, true);
  assert.equal(r2.hops[1].host, 'evil.test');
});

test('redirects: missing / oversized Location handled without following', async () => {
  const mk = (headers) => ({
    lookup: async () => [{ address: '8.8.8.8', family: 4 }],
    request: (isHttps, o, cb) => fakeReq(cb, { status: 302, headers }),
    allowedPorts: undefined,
  });
  const a = await inspectUrl('http://x.test/', mk({}));
  assert.equal(a.signals.securityAnomaly, true);
  const b = await inspectUrl('http://x.test/', mk({ location: 'http://y.test/' + 'a'.repeat(9000) }));
  assert.equal(b.signals.securityAnomaly, true);
  assert.equal(b.hops.length, 1);
});

// ── size limits ──────────────────────────────────────────────────────────────

test('limits: body larger than 50 KB is aborted and flagged', async () => {
  let written = 0;
  setHandler((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    const chunk = Buffer.alloc(8 * 1024, 97);
    const timer = setInterval(() => { written += chunk.length; if (!res.write(chunk) || written > 2_000_000) clearInterval(timer); }, 1);
    res.on('close', () => clearInterval(timer));
  });
  const r = await inspectUrl(`${base()}/big`, LOCAL);
  assert.equal(r.outcome, OUTCOME.COMPLETED);
  assert.equal(r.signals.securityAnomaly, true);
  assert.ok(r.evidence.some((e) => /oversized response body/i.test(e.finding)));
  assert.ok(written < 1_000_000, 'download was aborted, not drained');
});

test('limits: body of exactly 50 KB is accepted', async () => {
  setHandler((req, res) => res.end(Buffer.alloc(NETWORK_LIMITS.MAX_RESPONSE_BODY_BYTES, 97)));
  const r = await inspectUrl(`${base()}/exact`, LOCAL);
  assert.equal(r.signals.securityAnomaly, false);
});

test('limits: gzip bomb (tiny on the wire, 20 MB decompressed) is aborted at 50 KB', async () => {
  const bomb = zlib.gzipSync(Buffer.alloc(20 * 1024 * 1024, 0));
  assert.ok(bomb.length < NETWORK_LIMITS.MAX_RAW_BODY_BYTES, 'fixture must be small on the wire');
  setHandler((req, res) => { res.writeHead(200, { 'Content-Encoding': 'gzip' }); res.end(bomb); });
  const t0 = Date.now();
  const r = await inspectUrl(`${base()}/bomb`, LOCAL);
  assert.ok(r.evidence.some((e) => /oversized response body/i.test(e.finding)));
  assert.equal(r.signals.securityAnomaly, true);
  assert.ok(Date.now() - t0 < 3000);
});

test('limits: deflate and brotli bombs are aborted too; small compressed bodies are fine', async () => {
  for (const [enc, buf] of [['deflate', zlib.deflateSync(Buffer.alloc(5 * 1024 * 1024))], ['br', zlib.brotliCompressSync(Buffer.alloc(5 * 1024 * 1024))]]) {
    setHandler((req, res) => { res.writeHead(200, { 'Content-Encoding': enc }); res.end(buf); });
    const r = await inspectUrl(`${base()}/b`, LOCAL);
    assert.equal(r.signals.securityAnomaly, true, enc);
  }
  setHandler((req, res) => { res.writeHead(200, { 'Content-Encoding': 'gzip' }); res.end(zlib.gzipSync('hello world')); });
  const ok = await inspectUrl(`${base()}/ok`, LOCAL);
  assert.equal(ok.signals.securityAnomaly, false);
});

test('limits: corrupt gzip stream → protocol anomaly, no crash', async () => {
  setHandler((req, res) => { res.writeHead(200, { 'Content-Encoding': 'gzip' }); res.end(Buffer.from('definitely not gzip')); });
  const r = await inspectUrl(`${base()}/c`, LOCAL);
  assert.equal(r.outcome, OUTCOME.COMPLETED);
  assert.equal(r.signals.securityAnomaly, true);
});

test('limits: unknown content-encoding → body not read, no anomaly, no crash', async () => {
  setHandler((req, res) => { res.writeHead(200, { 'Content-Encoding': 'zstd' }); res.end(Buffer.alloc(1000)); });
  const r = await inspectUrl(`${base()}/z`, LOCAL);
  assert.equal(r.outcome, OUTCOME.COMPLETED);
});

test('limits: response headers larger than 16 KB are aborted', async () => {
  setHandler((req, res) => { res.writeHead(200, { 'X-Big': 'a'.repeat(20 * 1024) }); res.end('x'); });
  const r = await inspectUrl(`${base()}/h`, LOCAL);
  assert.ok(r.evidence.some((e) => /oversized response headers/i.test(e.finding)), JSON.stringify(r.evidence));
  assert.equal(r.signals.securityAnomaly, true);
});

// ── time limits ──────────────────────────────────────────────────────────────

test('timeout: server that never answers is cut off by the inactivity timeout → UNAVAILABLE', async () => {
  setHandler(() => { /* never respond */ });
  const t0 = Date.now();
  const r = await inspectUrl(`${base()}/hang`, { ...LOCAL, limits: { HOP_INACTIVITY_TIMEOUT_MS: 250 } });
  assert.equal(r.outcome, OUTCOME.UNAVAILABLE);
  assert.ok(Date.now() - t0 < 2000);
});

test('timeout: slow-loris trickle is cut off by the hard per-hop deadline', async () => {
  setHandler((req, res) => {
    res.writeHead(200);
    const t = setInterval(() => res.write('a'), 100); // never idle for 300 ms
    res.on('close', () => clearInterval(t));
  });
  const t0 = Date.now();
  const r = await inspectUrl(`${base()}/slow`, { ...LOCAL, limits: { HOP_INACTIVITY_TIMEOUT_MS: 300, HOP_TOTAL_TIMEOUT_MS: 600 } });
  assert.equal(r.outcome, OUTCOME.UNAVAILABLE);
  assert.ok(Date.now() - t0 < 2500);
});

test('timeout: total deadline stops long redirect chains', async () => {
  setHandler((req, res) => {
    const n = Number(req.url.replace('/t', '')) || 0;
    setTimeout(() => { res.writeHead(302, { Location: `/t${n + 1}` }); res.end(); }, 120);
  });
  const r = await inspectUrl(`${base()}/t0`, { ...LOCAL, limits: { TOTAL_TIMEOUT_MS: 300 } });
  assert.ok([OUTCOME.UNAVAILABLE, OUTCOME.COMPLETED].includes(r.outcome));
  assert.ok(seen.length < 8);
});

test('connect failure → UNAVAILABLE (closed port)', async () => {
  const r = await inspectUrl('http://good.test:1/', LOCAL);
  assert.equal(r.outcome, OUTCOME.UNAVAILABLE);
});

// ── TLS ──────────────────────────────────────────────────────────────────────

test('TLS: self-signed certificate is REJECTED (verification stays on) and flagged', async () => {
  const r = await inspectUrl(`https://good.test:${tlsPort}/`, LOCAL);
  assert.equal(r.signals.securityAnomaly, true);
  assert.ok(r.evidence.some((e) => /TLS certificate verification failed/.test(e.finding) && e.severity === 'HIGH'));
  assert.equal(r.hops[0].httpStatus, null, 'no HTTP response was accepted');
});

test('proxy: HTTP(S)_PROXY environment variables are not used', async () => {
  const saved = { a: process.env.HTTP_PROXY, b: process.env.http_proxy, c: process.env.NODE_USE_ENV_PROXY };
  process.env.HTTP_PROXY = process.env.http_proxy = 'http://127.0.0.1:1';
  process.env.NODE_USE_ENV_PROXY = '1';
  try {
    setHandler((req, res) => res.end('direct'));
    const r = await inspectUrl(`${base()}/`, LOCAL);
    assert.equal(r.outcome, OUTCOME.COMPLETED);
    assert.equal(seen.length, 1, 'request reached the origin server directly');
  } finally {
    for (const [k, v] of [['HTTP_PROXY', saved.a], ['http_proxy', saved.b], ['NODE_USE_ENV_PROXY', saved.c]]) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
});

// ── minimal fake ClientRequest (protocol-level logic only) ───────────────────

function fakeReq(cb, { status, headers = {}, body = null }) {
  const req = new EventEmitter();
  req.setTimeout = () => req;
  req.destroy = () => {};
  req.end = () => {
    setImmediate(() => {
      const res = new EventEmitter();
      res.statusCode = status;
      res.headers = headers;
      res.destroy = () => {};
      cb(res);
      if (body) res.emit('data', body);
      res.emit('end');
    });
  };
  return req;
}

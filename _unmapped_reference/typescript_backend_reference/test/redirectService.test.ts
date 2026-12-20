import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, test } from "node:test";
import { createRedirectTracer, type RedirectTracerOptions } from "../src/services/url/redirectService.js";

let server: http.Server;
let origin: string;

before(async () => {
  server = http.createServer((req, res) => {
    const path = req.url ?? "/";
    const hop = /^\/hop\/(\d+)$/.exec(path);
    if (path === "/final") { res.statusCode = 200; res.end(); }
    else if (path === "/start") { res.statusCode = 302; res.setHeader("location", "/mid"); res.end(); }
    else if (path === "/mid") { res.statusCode = 301; res.setHeader("location", "/final"); res.end(); }
    else if (hop) { res.statusCode = 302; res.setHeader("location", `/hop/${Number(hop[1]) + 1}`); res.end(); }
    else if (path === "/to-metadata") { res.statusCode = 302; res.setHeader("location", "http://169.254.169.254/latest/meta-data/"); res.end(); }
    else if (path === "/hang") { /* never answers */ }
    else { res.statusCode = 404; res.end(); }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => { server.closeAllConnections(); server.close(); });

const options = (over: Partial<RedirectTracerOptions> = {}): RedirectTracerOptions => ({
  enabled: true, maxHops: 5, hopTimeoutMs: 1_000, totalTimeoutMs: 2_000,
  allowedPorts: new Set([Number(new URL(origin).port)]), allowPrivateAddresses: true, ...over
});

describe("redirect tracing (private addresses allowed so the fixture is reachable)", () => {
  test("follows a chain and reports the final URL", async () => {
    const tracer = createRedirectTracer(options());
    const trace = await tracer.trace(`${origin}/start`);
    assert.equal(trace.status, "SUCCESS");
    assert.equal(trace.redirected, true);
    assert.deepEqual(trace.hops.map((h) => h.statusCode), [302, 301, 200]);
    assert.equal(trace.finalUrl, `${origin}/final`);
    await tracer.close();
  });

  test("a non-redirect is reported as not redirected", async () => {
    const tracer = createRedirectTracer(options());
    const trace = await tracer.trace(`${origin}/final`);
    assert.equal(trace.redirected, false);
    await tracer.close();
  });

  test("stops at the hop limit", async () => {
    const tracer = createRedirectTracer(options({ maxHops: 3 }));
    const trace = await tracer.trace(`${origin}/hop/0`);
    assert.equal(trace.status, "UNAVAILABLE");
    assert.equal(trace.reason, "Maximum redirect hops reached.");
    assert.equal(trace.hops.length, 3);
    await tracer.close();
  });

  test("a hung server is cut off by the timeout", async () => {
    const tracer = createRedirectTracer(options({ hopTimeoutMs: 150 }));
    const trace = await tracer.trace(`${origin}/hang`);
    assert.equal(trace.reason, "Redirect analysis timed out.");
    await tracer.close();
  });

  test("a hostname is resolved through the guarded lookup and connected (success path)", async () => {
    const tracer = createRedirectTracer(options());
    const trace = await tracer.trace(`http://localhost:${new URL(origin).port}/start`);
    assert.equal(trace.status, "SUCCESS", trace.reason);
    assert.equal(trace.redirected, true);
    await tracer.close();
  });

  test("disabled tracer does no I/O", async () => {
    const tracer = createRedirectTracer(options({ enabled: false }));
    const trace = await tracer.trace(`${origin}/start`);
    assert.equal(trace.status, "UNAVAILABLE");
    assert.equal(trace.hops.length, 0);
    await tracer.close();
  });
});

describe("SSRF protection (production policy)", () => {
  const strict = () => createRedirectTracer(options({ allowPrivateAddresses: false }));

  test("never contacts loopback", async () => {
    let contacted = false;
    server.once("request", () => { contacted = true; });
    const tracer = strict();
    const trace = await tracer.trace(`${origin}/final`);
    assert.match(trace.reason ?? "", /blocked/);
    assert.equal(contacted, false);
    await tracer.close();
  });

  test("hostnames that resolve to loopback are blocked at connect time (DNS-level guard)", async () => {
    const tracer = createRedirectTracer(options({ allowPrivateAddresses: false,
      allowedPorts: new Set([Number(new URL(origin).port)]) }));
    const trace = await tracer.trace(`http://localhost:${new URL(origin).port}/final`);
    assert.match(trace.reason ?? "", /blocked/);
    await tracer.close();
  });

  test("a non-public start URL is refused before any request is made", async () => {
    // NOTE: per-hop re-validation of *later* hops (public -> 169.254.169.254) is not exercised
    // end-to-end: the fixture itself lives on loopback. It is covered by the shared
    // `assertSafeDestination` tests plus the loop in redirectService.ts calling it every hop.
    const tracer = createRedirectTracer(options({ allowPrivateAddresses: false }));
    const trace = await tracer.trace(`${origin}/to-metadata`);
    assert.equal(trace.status, "UNAVAILABLE");
    assert.equal(trace.hops.length, 0);
    await tracer.close();
  });

  test("disallowed ports are refused", async () => {
    const tracer = createRedirectTracer(options({ allowPrivateAddresses: true, allowedPorts: new Set([80, 443]) }));
    const trace = await tracer.trace(`${origin}/final`);
    assert.match(trace.reason ?? "", /blocked/);
    await tracer.close();
  });
});

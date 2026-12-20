#!/usr/bin/env node
/**
 * Differential test: sends one corpus to the ORIGINAL server and the REFACTORED server and
 * diffs the responses. Usage:
 *   node scripts/compare-with-legacy.mjs <legacyBaseUrl> <newBaseUrl>
 * Start the refactored server with REDIRECT_ALLOW_PRIVATE_ADDRESSES=true and
 * REDIRECT_ALLOWED_PORTS=80,443,9911 so the local redirect fixture below is reachable.
 */
import http from "node:http";

const [legacy, next] = process.argv.slice(2);
if (!legacy || !next) { console.error("usage: compare-with-legacy.mjs <legacyBaseUrl> <newBaseUrl>"); process.exit(2); }

// Local redirect fixture (both servers may reach loopback in this harness).
const fixture = http.createServer((req, res) => {
  const routes = { "/a": ["302", "/b"], "/b": ["301", "/c"], "/c": ["200"], "/loop": ["302", "/loop"] };
  const [status, location] = routes[req.url] ?? ["404"];
  res.statusCode = Number(status); if (location) res.setHeader("location", location); res.end();
});
await new Promise((r) => fixture.listen(9911, "127.0.0.1", r));

const ctxs = [
  undefined,
  { contextType: "MERCHANT_PAYMENT", claimedName: "ABC Cafe" },
  { contextType: "AUTHENTICATION", claimedName: "Example Bank", claimedAction: "Sign in" },
  { contextType: "INFORMATION_ACCESS", description: "menu" },
  { contextType: "GENERAL" }
];
const payloads = [
  "https://example.com/", "https://example.com/login?next=%2Fhome", "http://a.b.c.d.e.example.com/", "https://" + "a".repeat(40) + ".com/" + "p".repeat(520),
  "http://192.168.1.10/pay", "http://8.8.8.8/", "https://malicious-demo.example/x", "https://phishing-demo.example", "https://suspicious-demo.example/",
  "https://abc-cafe-login.example/", "HTTPS://EXAMPLE.COM:8443/Path", "https://example.com/#frag", "https://user@example.com/",
  "upi://pay?pa=abc@upi&pn=ABC%20Cafe&am=100&cu=INR&tr=T1&tn=Bill&mc=5812", "upi://pay?pa=fraud-demo@upi&pn=ABC%20Cafe", "upi://pay?pa=scam-demo@upi",
  "upi://pay?pa=suspicious-demo@upi&pn=Other", "upi://pay?pn=NoVpa", "upi://pay?pa=abc@upi", "UPI://PAY?pa=x@upi&pn=Zed", "upi:something", "upi://other?pa=x@y",
  "upi://pay?pa=a@b&pa=c@d", "upi://pay?pa=abc@upi&pn=Totally%20Different",
  "Hello from QRTrust", "URGENT verify now: send your OTP", "please pay via upi to my account", "visit https://example.org/offer today", "WIFI:S:home;T:WPA;P:secret;;", "menu: tea, coffee"
];
const modes = [undefined, "QUICK", "AUTO", "STANDARD", "DEEP"];

const cases = [];
for (const payload of payloads) for (const mode of modes) for (const context of ctxs) cases.push({ payload, mode, context });
for (const p of ["http://127.0.0.1:9911/a", "http://127.0.0.1:9911/c", "http://127.0.0.1:9911/loop"])
  for (const mode of ["QUICK", "STANDARD"]) cases.push({ payload: p, mode, context: undefined });

const mask = (r) => {
  if (!r || typeof r !== "object") return r;
  const o = structuredClone(r);
  delete o.requestId; delete o.timestamps;
  for (const e of o.evidence ?? []) delete e.id;
  return o;
};
const post = async (base, body) => {
  const res = await fetch(`${base}/scan/analyze`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { http: res.status, body: mask(await res.json()) };
};

const stable = (v) => JSON.stringify(v, (_k, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort()) : x));
let same = 0; const diffs = [];
for (const c of cases) {
  const [a, b] = [await post(legacy, c), await post(next, c)];
  if (stable(a) === stable(b)) same += 1; else diffs.push({ c, a, b });
}
console.log(`cases: ${cases.length}  identical: ${same}  different: ${diffs.length}`);
const lines = (r) => [
  `HTTP ${r.http} status=${r.body?.status ?? r.body?.error?.code} risk=${stable(r.body?.risk)} completeness=${r.body?.analysis?.completeness}`,
  ...(r.body?.evidence ?? []).map((e) => `${e.type}/${e.severity}/${e.status}: ${e.finding}`),
  ...(r.body?.error ? [`error: ${r.body.error.message}`] : [])
];
const groups = new Map();
for (const { c, a, b } of diffs) {
  const la = lines(a), lb = lines(b);
  const removed = la.filter((l) => !lb.includes(l)), added = lb.filter((l) => !la.includes(l));
  const key = stable({ removed, added });
  const g = groups.get(key) ?? { removed, added, n: 0, example: c.payload.slice(0, 60) };
  g.n += 1; groups.set(key, g);
}
for (const g of groups.values()) {
  console.log(`\n── ${g.n} case(s), e.g. ${JSON.stringify(g.example)}`);
  g.removed.forEach((l) => console.log(`   - legacy: ${l}`));
  g.added.forEach((l) => console.log(`   + new   : ${l}`));
}
fixture.close();

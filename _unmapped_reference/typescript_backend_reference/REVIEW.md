# QRTrust Backend — Technical Review & Refactor Justification

**Scope.** The upload is a complete backend (40 files, ~1,800 lines of ES-module JavaScript),
not a single snippet, so the review covers all of it. Every claim below is tagged
**[measured]** (I ran it against the original code), **[tested]** (a test in this repo proves it),
or **[analysis]** (reasoned from the code, not run).

**Result.** The service was rewritten in strict TypeScript. On a 756-request differential corpus
the refactor is byte-identical to the original in 716 cases; the other 40 are the two intentional
SSRF-policy changes (§5). 61 automated tests pass. Nine security findings (1 critical, 2 high), five correctness bugs and seven concurrency/performance
issues were fixed. Three scoring defects were deliberately **kept** because fixing them changes
risk results; they are listed in §4 with one-line fixes so you can decide.

---

## 1. Findings

### Security

| ID | Sev. | Finding | Evidence | Fix |
|---|---|---|---|---|
| **S1** | **Critical** | **SSRF in redirect tracing.** `fetch()` is called on any attacker-supplied URL and on every `Location` header, with no scheme, port, or address checks. A QR code can make the server probe loopback, RFC-1918 networks, and cloud metadata (`169.254.169.254`). | **[measured]** A listener on `127.0.0.1` received 5 requests (`HEAD /probe`, then 4× the redirect target). | `network/ssrfGuard.ts`: validates every hop (scheme, port allow-list, IP literals) **and** every resolved address inside the socket's own DNS `lookup`, so DNS rebinding cannot slip between check and connect. **[tested]** now 0 requests reach the listener. |
| **S2** | **High** | **Event-loop DoS.** `jsQR` is synchronous CPU work on the main thread. One upload of image noise freezes every other request. | **[measured]** 2.5 s for 1 MP, 10 s for 4 MP, 68 s for 16 MP of noise. | Decode in a worker thread behind a concurrency limit, bounded queue (503 when full) and hard timeout. **[measured]** during a 3.4 s decode `/health` worst-case latency was 19 ms. |
| **S3** | **High** | **Decompression bomb.** sharp's default pixel limit is 268 MP and the full raster is allocated. | **[measured]** a 446 KB PNG (12000×12000) drove the server to ~1.6 GB RSS and 11.6 s. | `limitInputPixels` (50 MP default) plus downscale-on-decode to ≤1600 px. **[measured]** same file now rejected in 17 ms. |
| **S4** | Medium | **Detection bypasses.** (a) a trailing-dot host `evil.example.` misses the blacklist; (b) a UPI VPA with surrounding whitespace misses it; (c) IPv6-literal URLs are never flagged as "IP address" because `net.isIP("[::1]")` is `0`. | **[measured]** `malicious-demo.example.` → LOW/CLEAN vs `malicious-demo.example` → HIGH. IPv6 literal not flagged. | Canonicalise indicators once in the intelligence service; strip IPv6 brackets before `isIP`. |
| **S5** | Medium | **No rate limiting / unbounded work.** README acknowledges this, but the endpoint is both SSRF-capable and CPU-heavy. | [analysis] | `express-rate-limit` (default 60/min), configurable, `0` disables. |
| **S6** | Medium | **Unbounded input.** No cap on `payload` (JSON limit was 256 KB), context strings, or multipart field sizes. | [analysis] | `payload` ≤ 8192 chars (a QR holds ≤ 7089), context fields bounded, JSON body 32 KB, multipart `files/fields/parts` limits. |
| **S7** | Low | **Untrusted `x-request-id`** is echoed and logged verbatim (header/log injection, unbounded length). | **[measured]** 5000-char id echoed back. | Accept only `[A-Za-z0-9._-]{1,64}`, otherwise generate a UUID. **[tested]** |
| **S8** | Low | **Error handler leaks internals.** Any thrown `Error` returned its message with the status code. | **[measured]** `Cannot read properties of undefined (reading 'type')` in a 500 body. | Only recognised error types are described; everything else is an opaque 500. |
| **S9** | Low | **Brittle security rule.** The "force HIGH" hard rule was `/MALICIOUS/i.test(item.finding)`: it matched prose, so rewording or localising a message silently disabled it. | [analysis] | Typed `intelligenceVerdict` field, stripped from the wire format. **[tested]** |

### Correctness

| ID | Finding | Evidence | Fix |
|---|---|---|---|
| **C1** | **Crash on invalid input.** `inputResolver` spread `{ resolved: true, ...normalize() }`; for a malformed URL `normalize()` returned `valid:false` with no payload, then `canonicalPayload.type` threw. | **[measured]** `{"payload":"http://"}` → HTTP 500 | `ResolvedInput` is a discriminated union; result is a 200 `INVALID_PAYLOAD` (the designed behaviour). |
| **C2** | Bad multipart `context` JSON → 500 (plain `Error`). Non-image upload → 500 (plain `Error` from the multer filter). | **[measured]** both HTTP 500 | 400 `VALIDATION_ERROR` / 415 `UNSUPPORTED_MEDIA_TYPE`. |
| **C3** | Multipart *without* a file but with a JSON `context` string failed validation (request was routed to the JSON schema). | **[measured]** 400 | Route on `Content-Type`, not on `req.file`. |
| **C4** | `Number("")` is `0`: `PORT=` became port 0, `MAX_REDIRECT_HOPS=` disabled redirect tracing silently; `DEFAULT_ANALYSIS_MODE` accepted any string. | **[measured]** `port → 0`, `maxRedirectHops → 0` | zod-validated env, blank = unset, bad values fail at startup listing every problem. |
| **C5** | Middleware order: `express.json` ran before the request-id middleware, so body-parse errors had `requestId: undefined`. | [analysis] | Request-id first. |

### Concurrency & performance

JavaScript is single-threaded, so there were **no data races** in the classic sense. The real
issues were these:

| ID | Finding | Fix |
|---|---|---|
| **P1** | `evidenceService` used module-level mutable state (`Date.now()` + counter) for ids: unique only within one process lifetime, collision-prone across instances/restarts. | `randomUUID()`; no shared state. |
| **P2** | Reputation lookup and redirect trace were awaited **sequentially** although independent. | `Promise.all`. Latency = max, not sum. |
| **P3** | Intelligence providers were queried **sequentially**. With real APIs (Safe Browsing + VirusTotal) latency would add up. | Concurrent; `Promise.all` preserves array order, so tie-breaking is unchanged. **[tested]** 3×150 ms finishes < 350 ms. |
| **P4** | **Redirect timeout multiplied:** 5 s per hop × 5 hops = 25 s worst case holding a request and sockets (tarpit). | Overall `REDIRECT_TOTAL_TIMEOUT_MS` (10 s) via `AbortSignal.any`. |
| **P5** | No timeout on intelligence providers: one hung API hangs the request. | Per-provider `AbortSignal.timeout` + `abortable()`; failure degrades to `UNAVAILABLE`. **[tested]** |
| **P6** | `new Uint8ClampedArray(data)` copied the full raster; each hop opened a new connection. | Raster is now ≤ ~10 MB after downscale; pooled `undici` Agent for hops. |
| **P7** | No graceful shutdown (Render sends SIGTERM) and default 5-min request timeout. | SIGTERM/SIGINT drain, 10 s force-exit, `requestTimeout 30 s`, `keepAliveTimeout 65 s`. **[measured]** exits cleanly on SIGTERM. |

---

## 2. What changed structurally, and why

| Change | Pattern / reason |
|---|---|
| **JavaScript → strict TypeScript** (`strict`, `noUncheckedIndexedAccess`, `verbatimModuleSyntax`) | The brief asks for type safety. In a scoring engine, a mistyped severity string silently scores `0`; now it is a compile error. |
| **Closed vocabularies derive their types from the runtime tuples** (`as const` + `typeof X[number]`) | One source of truth shared by zod validators and compile-time types. They cannot drift. |
| **Discriminated unions** (`AnalysisDetails`, `ResolvedInput`, `NormalizeResult`, `QrDecodeResult`) | Illegal states unrepresentable. C1 was exactly an illegal-state bug. |
| **Composition root** (`container.ts`) + factories taking dependencies (`createUrlAnalyzer({ intelligence, redirects })`) | The original imported singletons everywhere, so nothing could be tested in isolation or swapped. Now `createApp()` takes its deps and tests mount it on port 0. |
| **Strategy table** `Record<QrType, PayloadAnalyzer>` | Replaced three copy-pasted `if` branches (plus an unreachable fourth). Adding a QR type without an analyzer is a compile error. |
| **Provider interface with `supports`** instead of `adapter.name === "MOCK_REPUTATION"` string checks | Open/closed: a new provider is added to one array. Also removed the three near-identical mock adapters in favour of one `createStaticIndicatorProvider` factory. |
| **Table-driven rules** (`urlStructureAnalyzer`, `textAnalyzer`, context verifiers) | Declarative data instead of repeated push-blocks; order preserved explicitly. |
| **Express 5 async handlers + central error mapping** (`ZodError`, `MulterError`, body-parser, `AppError`) | Controller lost its try/catch; every error → one envelope. |
| **Pure `loadEnv(source)`**, no `dotenv`, no global `env` import | Fail-fast, testable, and one fewer dependency (`node --env-file-if-exists`). |
| Removed dead code: `qrClassifier.js` (unused duplicate), 1-line re-export files, unreachable `UNSUPPORTED_TYPE` branches, duplicate `status !== SUCCESS` guards | Smaller surface, same behaviour. |
| New deps: `undici` (SSRF-capable dispatcher), `helmet`, `express-rate-limit`. Removed: `dotenv`. | Each is the standard tool for its job. |

---

## 3. Verification

* **61 tests, 0 failures** (`npm test`): unit tests, plus HTTP integration tests that use real QR images
  from an encoder (1-channel greyscale, 3000 px downscale, noise, blank, corrupt, bomb), SSRF
  matrix (decimal/hex/IPv6/IPv4-mapped literals, loopback-resolving hostnames, port/credential rules),
  rate limiting, load shedding, and one test per defect above labelled `REGRESSION`.
* **Differential test** (`scripts/compare-with-legacy.mjs`): 756 requests (30 payloads × 5 modes × 5
  contexts + 6 redirect chain/loop cases) to both servers, diffed after masking ids/timestamps:
  **716 identical, 40 different**, all 40 from the SSRF policy (§5).
* `tsc --noEmit` clean; production build (`dist/`) boots, decodes through the compiled worker and exits
  on SIGTERM.

**Not verified (be aware):**
* The sandbox has no general internet egress, so redirect tracing and DNS were tested against a local fixture and
  `localhost`, not against real public hosts.
* Re-validation of a *later* hop (public → `169.254.169.254`) is not exercised end-to-end, because the
  fixture lives on loopback. It rests on `assertSafeDestination` being called inside the hop loop plus
  its unit tests.
* No load/soak test. The worker-per-decode design spawns a thread per image (~tens of ms). A pool is the
  next step if throughput matters.
* "Functionally identical" is shown for the corpus above, not proven for all inputs.

---

## 4. Defects deliberately **preserved** (your call)

A refactor must not change results silently. These are real, but fixing them changes risk output.

| ID | Defect | Fix if you want it |
|---|---|---|
| **D1** | A `CLEAN` URL verdict is recorded as `DETECTED / MEDIUM` ("Threat intelligence returned CLEAN.") and adds **20 points**. Every ordinary URL gets score ≥ 20 and that sentence as a "reason". **[measured]** `https://example.com` → `score: 20`, reason "…returned CLEAN." The UPI path does it correctly. | `urlService.ts`: change the condition to `verdict === "MALICIOUS" \|\| verdict === "SUSPICIOUS"`, mirroring `upiAnalyzer.ts`. |
| **D2** | UPI: "no match" (`UNKNOWN`, provider available) is reported as `UNAVAILABLE`, lowering completeness and confidence. | Emit `NOT_DETECTED` for `UNKNOWN`; keep `UNAVAILABLE` for `UNAVAILABLE`. |
| **D3** | `strongContextMismatch` is computed by the hard rules but never used; a HIGH context mismatch scores 35 → MEDIUM. Also `context.evidenceId` was intended but never emitted (its condition checks an `id` that does not exist yet). | Apply `strongContextMismatch` in `riskEngine`; assign ids before building the context summary. |

### Recommendations (not implemented)

* **R1** Add CORS (Vercel frontend ↔ Render backend are different origins), and JWT/RBAC in front of `/scan`.
* **R2** Real providers (Safe Browsing, VirusTotal, Mongo `ThreatIndicators`) behind `IntelligenceProvider`.
* **R3** Context matching is **spoofable**: `abc-cafe-login.evil.com` "matches" the claimed name "ABC Cafe". Harmless today because
  `MATCH` is INFO-level and never lowers the score; do not let it reduce risk. Use registrable-domain comparison.
* **R4** UPI duplicate parameters (`pa=a&pa=b`) keep the *last* value; a payment app may use the first. Emit evidence on duplicates; validate VPA format and amount.
* **R5** Detect punycode / confusable (`xn--`) hostnames; skip the redirect fetch when intelligence already says `MALICIOUS`.
* **R6** Findings embed attacker-controlled text (`payeeName`); the frontend must render evidence as text, never HTML.
* **R7** Replace the per-image worker with a small pool (piscina) and swap `console` JSON for `pino` if log volume grows.

---

## 5. Intentional behaviour changes (complete list)

Everything else is identical on the corpus. These are the only differences.

| Change | Before | After |
|---|---|---|
| Redirect tracing contacts only ports 80/443 (`REDIRECT_ALLOWED_PORTS`) and refuses URLs with embedded credentials | contacted any port | `UNAVAILABLE`: "blocked by the network safety policy" (the 40 corpus diffs) |
| Redirect target is loopback / private / link-local / metadata | fetched | blocked, `UNAVAILABLE` |
| Total redirect budget 10 s | up to hops × 5 s | `UNAVAILABLE`: timed out |
| Malformed / blank payload | HTTP 500 | HTTP 200 `INVALID_PAYLOAD` |
| Bad multipart `context` / non-image upload | 500 | 400 / 415 |
| Multipart without file, with `context` string | 400 | works |
| Payload > 8192 chars or context fields over their length limits | accepted | 400 |
| Images > 50 MP rejected; larger images downscaled to ≤ 1600 px | decoded at full size | A tiny QR inside a huge photo may no longer decode. Tune `QR_MAX_DIMENSION`. |
| Decode > 5 s | unbounded | `UNREADABLE_QR` "timed out"; excess load → 503 |
| Blacklist matching canonicalised (trailing dot, case, whitespace) and IPv6 literals flagged | bypassable | detected |
| Invalid env values | silently `0`/`false`/any string | startup error |
| Unknown 5xx errors | message exposed | generic message |
| `x-request-id` | any string | `[A-Za-z0-9._-]{1,64}` else UUID |
| Evidence `id` format | `ev_<ms>_<n>` | `ev_<uuid>` |
| `unavailableChecks[0].reason` when payload invalid | n/a (crashed) | `INVALID_PAYLOAD` (was always `UNREADABLE_QR` for decode failures: unchanged) |

## 6. Migration checklist

1. Node ≥ 22.9; `npm install`; `cp .env.example .env`.
2. Render: set `NODE_ENV=production`, `TRUST_PROXY=1`; start with `npm run build && npm start`.
3. Add CORS and auth in front of `/api/v1/scan` before exposing publicly.
4. Decide D1–D3.

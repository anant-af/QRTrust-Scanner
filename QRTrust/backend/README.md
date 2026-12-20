# QRTrust Backend

Context-aware QR security API. Given the decoded string of a QR code it assesses
the **actual destination or action** behind it *before* the user proceeds.

Supported payload types (only these): **URL**, **UPI** (`upi://pay?...`), **TEXT**.

The React frontend is a separate project. This repository is the backend,
database and security layer.

## How a scan works

```
POST /api/scan/analyze  { "payload": "<decoded QR string>" }
        │
        ▼
 input validation (string, 1..8192 bytes)        → 400 / 413
        ▼
 payload classifier   http(s):// → URL   upi:// → UPI   anything else → TEXT
        ▼
 ┌───────────────┬────────────────────┬──────────────────────────────┐
 │ URL inspector │ UPI deep-link      │ TEXT analyzer                │
 │ DNS · SSRF    │ parser (pa/pn/am/  │ schemes, patterns, sensitive │
 │ redirects ·   │ cu …) + VPA rules  │ data; embedded URLs/VPAs     │
 │ TLS · limits  │                    │ extracted (never fetched)    │
 └───────────────┴────────────────────┴──────────────────────────────┘
        ▼
 threat lookup — internal `threatIndicators` collection only (one batched query)
        ▼
 deterministic risk engine  ← the ONLY source of riskScore / riskLevel
        ▼
 LLM explanation (optional, advisory, after the decision)
        ▼
 Scan persisted (minimized)  →  201 { scan, explanationStatus }
```

### Risk model (deterministic)

| Score | Level |
|-------|-------|
| 0–19 | `NO_KNOWN_INDICATORS` |
| 20–79 | `SUSPICIOUS` |
| 80–100 | `CONFIRMED_THREAT` — **only** if a threat indicator that is `VERIFIED` + `HIGH` confidence + `ACTIVE` matched |

Without that indicator a score ≥ 80 is clamped to 79 (`SUSPICIOUS`). The gate is
derived server-side from database documents; no client field can set it, and the
risk engine itself refuses to confirm without a qualifying indicator in its input.

Special states carry `riskScore = null`:

| Level | Meaning |
|-------|---------|
| `INVALID` | Payload is malformed for its type (e.g. `http://`, `upi://pay` without `pa`, bad amount). Stored as a valid document. |
| `UNKNOWN` | The destination host does not resolve and nothing else is known. |
| `UNAVAILABLE` | Analysis could not run (destination unreachable/timeout, or the threat database could not be consulted) and nothing else is known. `analysisStatus = FAILED`. |

A threat match or an independent signal always wins over `UNKNOWN`/`UNAVAILABLE`.

Signal weights (unchanged from the approved engine): threat indicator by
verification/confidence (VERIFIED+HIGH 80, VERIFIED+MEDIUM 50, VERIFIED+LOW 30,
UNVERIFIED 10), SSRF/private destination 70, dangerous redirect 60, UPI
suspicious finding 40, multiple suspicious redirects 25, payload pattern 20,
URL anomaly 15. A threat match is counted **once**.

### URL inspection (`services/urlService.js`)

For the initial URL **and every redirect target**: parse (http/https only),
strip and flag `user:pass@`, allow only ports 80/443, resolve DNS, classify
**every** returned address with the `ipaddr.js`-based public-unicast classifier
(loopback, private, link-local, multicast, reserved, IPv4-mapped / compatible,
NAT64, 6to4, Teredo, documentation, …) and refuse the hop if **any** address is
not public. The connection then goes to the validated IP itself (DNS pinning —
the hostname is never re-resolved, so rebinding after validation cannot help);
SNI and certificate verification still use the hostname.

Enforced limits: ≤ 7 redirects · response headers ≤ 16 KB · decompressed body
≤ 50 KB (gzip/deflate/brotli; raw ≤ 64 KB) · 3000 ms inactivity per hop · hard
8 s per hop and 20 s total (slow-loris) · TLS verification always on (TLS ≥ 1.2) ·
no proxy · keep-alive off · no cookies · `Location` ≤ 8 KB · redirect loops
detected. The inspector never throws for destination problems; it returns
evidence and signals.

Only `origin + pathname` is ever stored or reported. Query strings, fragments
and credentials are used in memory for the request only.

### Threat indicators

Collection `threatIndicators` (types `DOMAIN`, `URL`, `UPI`, `PATTERN`).
Lookups use the same canonicalizer as writes (IDN → punycode, lower-case, default
ports and fragments removed, …). `DOMAIN` indicators also match sub-domains.
URL hops (including redirect destinations), the UPI VPA, and URLs/VPAs embedded
in TEXT are looked up; `PATTERN` indicators are case-insensitive literal
substrings of TEXT payloads (at most 500 active patterns are evaluated). Only
`ACTIVE` indicators match. The `(indicator, indicatorType)` index is
intentionally non-unique, so concurrent identical upserts can create duplicates
(known limitation).

### LLM explanation layer (`services/llm/llmService.js`)

* Providers: `openai`, `together`, `mistral`, `openai-compatible` (needs
  `LLM_BASE_URL`), `gemini`. API keys travel **only in headers** (never in URLs).
* Runs **after** the deterministic decision and can never change score, level,
  verdict or evidence. Output is untrusted text: parsed as JSON, whitelisted to
  `explanation`, `keyFindings`, `userAdvice`, size-limited to the schema limits,
  control characters removed; anything malformed is discarded.
* The model receives a minimized context: payload type, level, score, evidence
  severity/type, short finding strings and the destination **origin only**
  (inside an "untrusted data" block; delimiter markers are neutralized). It never
  receives raw payloads, paths, queries, credentials, indicator ids/values,
  VPAs or secrets.
* Provider response ≤ 256 KB, hard wall-clock timeout (`LLM_TIMEOUT_MS`),
  non-2xx and malformed replies degrade to "no explanation". A scan never fails
  because of the LLM: `llmExplanation` is `null` and `explanationStatus` is
  `DISABLED` or `UNAVAILABLE`.
* Disabled by default (`LLM_ENABLED=false`); the UI should always present the
  deterministic verdict prominently — the explanation is advisory prose.

## API

| Endpoint | Anonymous | ADMIN | Notes |
|----------|:---------:|:-----:|-------|
| `POST /api/scan/analyze` | ✔ | ✔ | body ≤ 8 KB, 30 req/min/IP. Only `payload` is read (`qr_data` accepted as an alias). Returns `201 { scan, explanationStatus }`. |
| `GET /api/scan/:id` | ✔ | ✔ | 60 req/min/IP. Reduced **public view**: no indicator ids, no evidence `details`, URL target reduced to origin, UPI target masked. |
| `POST /api/reports` | ✔ | ✔ | anonymous (no identity stored); must reference an existing scan |
| `POST /api/auth/login` | ✔ | ✔ | body ≤ 512 B, 10 attempts / 15 min / IP |
| `POST /api/auth/logout` | 401 | ✔ | stateless JWT — client discards the token |
| `GET /api/admin/scans` | 401 | ✔ | `page`, `limit` (≤ 100), `riskLevel`, `payloadType`, `analysisStatus`; full view |
| `GET /api/admin/audit`, `GET /api/admin/audit/:id` | 401 | ✔ | read-only |
| `GET /api/admin/reports`, `GET`/`PATCH /api/admin/reports/:id` | 401 | ✔ | review audited (`REPORT_REVIEWED`) |
| `GET`/`POST /api/admin/threats`, `GET`/`PATCH`/`DELETE /api/admin/threats/:id` | 401 | ✔ | `DELETE` = soft-disable (`INACTIVE`) |

Error shape: `{ "error": { "code": "...", "message": "..." } }`. Notable codes:
`PAYLOAD_REQUIRED` 400, `PAYLOAD_TOO_LARGE` 413, `INVALID_ID` 400, `NOT_FOUND` 404,
`RATE_LIMITED` 429, `SERVICE_BUSY` 503 (+`Retry-After`; at most 25 scans in flight),
`SCAN_STORE_UNAVAILABLE` 503. There is no promotion/demotion endpoint and no
other route (no health endpoint).

Body limits are per route (there is deliberately **no** global JSON parser):
scan 8 KB · threat 2 KB · report 2 KB · report review 512 B · login 512 B.
CORS allows exactly `GET, POST, PATCH, DELETE` from the configured origins.

## Data model

Exactly five collections: `users` (role `ADMIN` only; no email/name/username),
`scans`, `threatIndicators`, `reports` (anonymous), `auditEvents`
(application-level append-only: update/delete/replace/save/bulk operations are
blocked in code; this is **not** cryptographic immutability, and raw driver
access bypasses it). Validators (`$jsonSchema`) and indexes are created by
`initDatabase`.

A scan stores: payload type, analysis status, score/level, minimized target
(URL → origin+path, UPI → canonical VPA, TEXT → none), matched indicator ids,
≤ 20 evidence items, and the optional explanation. The raw QR payload is never
stored.

## Setup

Requirements: Node ≥ 20, MongoDB **as a replica set** (transactions are used by
admin bootstrap and the last-admin guard).

```bash
# one-time local replica set
mongod --replSet rs0 --dbpath ./data &
mongosh --eval 'rs.initiate()'

npm ci
cp .env.example .env        # then edit .env
npm run create-admin        # one-time; only works while no admin exists
npm start
```

`npm run create-admin` prints the new admin id. Login is `adminId` + password
(no email/username exists). Password and confirmation are read from the TTY
(hidden) or from piped stdin.

### Environment variables

| Variable | Purpose |
|----------|---------|
| `NODE_ENV`, `PORT` | runtime |
| `MONGODB_URI` | replica-set URI, e.g. `mongodb://127.0.0.1:27017/qrtrust?replicaSet=rs0` (local host enforced outside production) |
| `JWT_SECRET` | ≥ 32 random chars (HS256, 15-minute tokens, fixed) |
| `BCRYPT_ROUNDS` | 10–15 |
| `CORS_ORIGINS` | comma-separated exact origins (`*` rejected) |
| `RATE_LIMIT_WINDOW_MS`, `RATE_LIMIT_MAX` | global per-IP limit |
| `TRUST_PROXY` | trusted proxy hops, 0–3 (Render: `1`) |
| `LLM_ENABLED`, `LLM_PROVIDER`, `LLM_MODEL`, `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_TIMEOUT_MS` | explanation layer |

Deployment notes: set `TRUST_PROXY=1` behind Render's proxy; consider
`UV_THREADPOOL_SIZE=16` (DNS lookups and bcrypt share libuv's thread pool).
Never commit `.env`.

## Testing

```bash
npm test               # everything; MongoDB suites SKIP (and say so) if no DB
npm run test:mongo     # everything against MongoDB; unreachable DB / wrong replica set = FAILURE
```

`npm run test:mongo` defaults to `mongodb://127.0.0.1:27017/qrtrust_test?replicaSet=rs0`
and requires `setName = rs0`. The integration suites **delete data**, so they
refuse to load unless the database name contains `test`. Test files run one at a
time because the Mongo suites share a database.

Coverage highlights: real-Express-app tests for body limits, CORS preflight
(GET/POST/PATCH/DELETE), access control and rate limiting (with and without
`TRUST_PROXY`); URL inspector against real local servers (SSRF, DNS pinning,
redirects, gzip bombs, header limits, slow-loris, TLS rejection);
`upi://pay` parsing; the full scan pipeline (all ten product scenarios);
LLM provider layer against a fake provider; threat gate, canonicalization,
audit append-only and report anonymity. `tests/scanFlow.mongo.test.js` repeats
the product flow against a real database (query behaviour, validators, indexes,
five collections, transactions, reports, audit).

`tests/fixtures/selfsigned.*` is a throw-away, test-only certificate.

## Security model (summary)

* The deterministic engine is the only authority; the LLM is advisory.
* SSRF: every hop, every resolved address, pinned connection, bounded I/O.
* Auth: bcrypt, constant-work login path, HS256-only JWT with fixed 15-minute
  expiry, DB-backed role/active check, ADMIN-only, last-admin guard, no token
  blacklist (stateless logout).
* Inputs: per-route size limits, strict parsing, enum-validated query params,
  `sanitizeFilter` enabled, no client-controlled risk fields.
* Privacy: anonymous scans and reports, minimized storage, no IPs persisted.
* Public scan ids are not secret (ObjectIds are partly predictable), hence the
  reduced public view and the read rate limit.

Known limitations: non-unique threat index (possible duplicates under
concurrency); audit writes are best-effort (a mutation can succeed if its audit
insert fails); the UPI PSP-handle heuristic (e.g. `@ybl`, `@paytm`, `@sbi`) is shown
as evidence but does not change the score by itself, because these are real, common
handles (every other UPI finding scores); only ports 80/443 are inspected;
`expiresAt` is not enforced by lookups (use `status`).

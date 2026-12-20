# QRTrust Backend (TypeScript)

Context-aware QR security analysis engine. Backend-only. See **REVIEW.md** for the full
technical review, the list of defects found, and the justification for every change.

## Run

Requires **Node ≥ 22.9** (Node 20 reached end-of-life in April 2026).

```bash
npm install
cp .env.example .env
npm run dev          # tsx watch
npm test             # 61 tests
npm run typecheck
npm run build && npm start
```

## Layout

```
src/
  server.ts            process lifecycle: listen, timeouts, graceful shutdown
  app.ts               createApp(deps)  – pure factory, no port binding (testable)
  container.ts         composition root – the only place concrete classes are chosen
  config/              constants (closed vocabularies) + zod-validated env
  types/               domain types (discriminated unions)
  schemas/             request validation (zod)
  middleware/          request-id, access log, rate limit, upload, error mapping
  controllers/ routes/
  services/
    analysisService    orchestrator (Record<QrType, PayloadAnalyzer> strategy table)
    input/             normalise → classify → (image → worker-thread jsQR)
    url/ upi/ text/    one analyzer per QR type
    network/ssrfGuard  SSRF defences
    intelligence/      provider registry; add real providers here
    context/ risk/ evidence/ response/
test/                  unit + HTTP integration
scripts/compare-with-legacy.mjs   differential test against the original server
```

## Wiring a real threat-intelligence provider

Implement `IntelligenceProvider` (`name`, `supports`, `lookup(target, { signal })`) and add it to
the `providers` array in `src/container.ts`. Timeouts, failure isolation, concurrency and verdict
precedence are handled by the service.

## Deploying behind Render / any proxy

* Set `TRUST_PROXY=1` so the rate limiter sees real client IPs.
* The browser frontend (Vercel) is on another origin: add CORS (not included; see REVIEW.md §7).
* This service has **no authentication**. Put it behind the project's JWT/RBAC layer.
* Never set `REDIRECT_ALLOW_PRIVATE_ADDRESSES=true` in production (it disables the SSRF address checks).

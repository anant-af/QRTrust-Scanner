# QRTrust reorganization report

ZIP layout: `QRTrust/` (strictly the PDF hierarchy), `_unmapped_reference/` (source material with no place in the PDF), this report.

## Verification performed
- Backend: after moving files and rewriting every relative `require`, `npm test` gives **648 pass / 0 fail / 5 skipped** — identical to the supplied `npm-test-output.txt`.
- Frontend: `vite build` succeeds; `oxlint` reports 0 errors (66 pre-existing style warnings, none from the new files).
- Not run: a live app against MongoDB, or the browser camera flow.

## Source choices (conflicts)
| Source | Decision |
|---|---|
| Database_And_Security (JS, Mongoose, JWT, 653 tests) | **Base of `backend/`** — only complete implementation in the PDF's stack |
| Folder_backend/backend (PDF-shaped skeleton) | Names used as the target. Most files were 0 bytes; the few with content were TypeScript copies saved as `.js` (would not run) — not used |
| Folder_backend/qrtrust-backend (TypeScript, stateless pipeline, redirect tracing, image decode) | Different stack/design; kept intact in `_unmapped_reference/typescript_backend_reference/` |
| llmService_1 `llmService.js` (Gemini prototype) | Backend already has a hardened, tested `llmService.js` that supports Gemini and is wired into the scan pipeline, so that one is `services/llmService.js`. Prototype kept in `_unmapped_reference/llmService_prototype/` |
| llmService_1 YOLO tamper-detection | Outside the PDF; kept in `_unmapped_reference/physical_tampering_ml/` (code, labels, yaml, contact sheet, yolov8n.pt). **Dataset images omitted** (~170 MB) — copy `physical_tampering/dataset/images` from your original zip |
| Two identical frontend zips | Same file (identical checksum); used once |

## Backend mapping (old path in Database_And_Security -> new)
- controllers/auth/authController.js -> controllers/authController.js
- controllers/scan/scanController.js -> controllers/scanController.js
- controllers/report/reportController.js -> controllers/reportController.js
- controllers/threat/threatController.js + controllers/audit/auditController.js -> controllers/adminController.js (merged)
- middleware/auth.js -> authMiddleware.js (+ `requireAdmin` split into new roleMiddleware.js, re-exported)
- middleware/rateLimits.js -> rateLimitMiddleware.js; middleware/bodyLimits.js -> validationMiddleware.js
- routes/*.routes.js -> authRoutes / scanRoutes / reportRoutes / adminRoutes.js; routes/index.js unchanged
- services/scan/scanService.js -> analysisService.js; urlInspection/urlInspector.js -> urlService.js; upiParser/upiParser.js -> upiService.js; threatLookup/threatMatcher.js -> reputationService.js; llm/llmService.js -> llmService.js; riskEngine/riskEngine.js -> riskService.js
- Supporting services moved flat into services/: ssrfDetector, threatService, indicatorCanonicalizer, evidence, payloadClassifier, scanView, textAnalysis, auditService, authService, reportService
- models/* unchanged (plus constants, validators, mongoSchemas, initDatabase, index)
- config/db.js, server.js unchanged; `.env` created from `.env.example` (placeholders only, no secrets)

## Frontend mapping
- `contexts/` -> `context/` (PDF name); `store/sceneStore.js` -> `context/sceneStore.js`; all imports updated
- New files split out of existing code (PDF component list): `components/RiskCard.jsx`, `DestinationCard.jsx`, `LoadingAnalysis.jsx` (from result/ components), `QRReader.jsx` (viewfinder/controls JSX from pages/Scanner.jsx; scanning logic stays in the page). Existing imports still work.
- `package.json`, `vite.config.js`, `index.html` kept at `frontend/` root (Vite requires it; the PDF tree shows package.json under src/, which looks like a typo).
- `dist/` (build output) dropped; `lint-results.txt`, `audit.txt`, `temp_readme.txt` moved to `_unmapped_reference/frontend_misc/`.
- Extra pages beyond the PDF list (Dashboard, Analysis, Reports, Profile, AdminHealth/Reports/Threats, NotFound, Unauthorized) are kept; most match PDF routes.

## Items outside the PDF tree but kept in backend/ (needed)
`app.js`, `scripts/` (createAdmin, testMongo), `tests/`, `README.md`, `.env.example`, `.gitignore`, `package-lock.json`; frontend `src/App.css`, `src/index.css`.

## Gaps (PDF vs supplied code) — not invented
- `routes/userRoutes.js` is an unmounted empty placeholder: no user accounts in the source (auth is admin-only login/logout).
- Backend has no `POST /api/auth/register`, `GET /api/users/profile`, `GET /api/scan/history`, `GET /api/reports/my`, `/api/admin/stats`, `/users`, `/blacklist` (threat CRUD at `/api/admin/threats` is the closest). The frontend calls several of these (it has mock adapters), so wiring them is the main remaining work.
- `utils/` is empty. `reputationService` only matches the internal threat-indicator DB; no external reputation API.
- Set `MONGODB_URI` and `JWT_SECRET` in `backend/.env` before starting.

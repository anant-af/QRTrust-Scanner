# QRTrust — Context-Aware QR Security System

QRTrust is a full-stack cybersecurity web application designed to inspect QR codes and URLs **before** a user opens a link or completes a payment. A QR code image itself is never treated as proof of trustworthiness—QRTrust extracts the payload, analyzes its destination and security signals, checks internal threat indicators, and produces a deterministic risk assessment backed by structured evidence.

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Problem Statement](#problem-statement)
3. [Objectives](#objectives)
4. [Features](#features)
5. [Tech Stack](#tech-stack)
6. [Project Structure](#project-structure)
7. [Installation & Setup Instructions](#installation--setup-instructions)
8. [Usage Guide](#usage-guide)
9. [API Overview](#api-overview)
10. [Security & Risk Model](#security--risk-model)
11. [Testing & Verification](#testing--verification)
12. [Conclusion](#conclusion)

---

## Project Overview

QRTrust combines a React/Vite frontend (featuring a 3D Three.js environment and a dark technical UI) with a Node.js/Express backend and MongoDB persistence (enforcing Mongoose schemas and `$jsonSchema` validators). Users can inspect targets via three unified entry points—manual URL entry, live camera scanning, or QR image upload—and all three route through the same backend analysis pipeline.

---

## Problem Statement

QR codes hide their actual destination or action from the human eye. Attackers exploit this opacity through:

- **Malicious or spoofed URLs** placed over legitimate parking meters, posters, or menus that redirect victims to phishing or illicit pages.
- **Cloaked redirect chains** and query-parameter obfuscation that obscure the final destination host.
- **Deceptive payment (UPI) payloads** with malformed or flagged payee VPAs.
- **Embedded or unexpected payloads** (plain text containing links/VPAs, Wi-Fi configurations, or unrecognized data).

Opening or executing a QR payload directly leaves users vulnerable before any warning can be shown.

---

## Objectives

- **Inspect before action**: Decode and analyze QR/URL payloads without automatically navigating to or executing them.
- **Deterministic risk evaluation**: Compute risk scores and levels exclusively on the server using verifiable rules, security checks, and database-backed threat indicators—never from client-supplied risk fields.
- **Data minimization**: Store only minimized targets (origin + pathname for URLs, canonical VPA for UPI, nothing raw for text) rather than raw QR payloads.
- **Community-assisted threat defense**: Enable anonymous reporting of suspicious or falsely-safe payloads with admin review and threat-indicator management.
- **Resilient scanning experience**: Support live camera decoding, QR image upload, and manual URL testing in one cohesive interface with graceful fallbacks.

---

## Features

### Unified Security Inspection Hub (`/scanner`)
- **Manual URL Check (`CHECK A URL`)**: Paste or type an HTTP/HTTPS URL (auto-normalizes bare domains to `https://`), validates input, prevents automatic navigation, and submits to the backend analysis pipeline.
- **Live Camera QR Scanner**: Uses direct `navigator.mediaDevices.getUserMedia` with native `BarcodeDetector` (when supported) plus an undistorted `ZXing.QRCodeReader` decoder (`TRY_HARDER: true`). Includes center-square crop and full-frame passes, `GlobalHistogramBinarizer` glare handling, `InvertedLuminanceSource` dark-mode QR support, and mirrored-webcam fallback.
- **QR Image Upload**: Decodes uploaded QR images across multiple scales with `32px` quiet-zone padding (white and black backgrounds) so tightly cropped screenshots scan reliably.
- **Camera Switching & Fallbacks**: Prefers rear/standard cameras over virtual/IR cameras, provides camera switching when multiple video devices exist, and displays clear error messages for denied permissions, missing hardware, or busy cameras.

### Multi-Payload Analysis Pipeline
- **URL Analysis**: Redirect inspection, SSRF detection, heuristic pre-filtering, internal threat indicator lookup (including hostnames extracted from query parameters), and optional external/LLM advisory checks.
- **UPI Analysis**: Parses `upi://pay` URIs, canonicalizes VPAs, validates fields, and checks suspicious patterns and internal threat indicators.
- **TEXT Analysis**: Inspects text content and extracts embedded URLs and VPAs (without fetching them) for reputation lookup.
- **Wi-Fi & Unknown Payloads**: Frontend result views handle `URL`, `UPI`, `TEXT`, `WIFI`, and `UNKNOWN` payloads with explicit action policies.

### Deterministic Risk Engine & Evidence
- Scores and classifies scans exclusively on the backend (`CONFIRMED_THREAT`, `SUSPICIOUS`, `NO_KNOWN_INDICATORS`, `UNKNOWN`, `UNAVAILABLE`, `INVALID`).
- Returns structured evidence items with `type`, `source`, `finding`, `severity`, and optional `details`.
- Optional advisory LLM explanation layer (`LLM_ENABLED=false` by default) that cannot override the deterministic verdict.

### Threat Reporting & Admin Panel
- **Anonymous Reporting**: Public report submission without storing submitter IP or identity.
- **Admin Endpoints (`/api/admin/*`)**: JWT-authenticated, role-gated (`ADMIN`) endpoints for viewing scans, reviewing/acting on reports, managing `ThreatIndicator` records (create/upsert, update, soft-disable), and inspecting read-only audit logs.

### Cinematic 3D Experience & UI
- **Pre-Website 3D Entrance**: Full-screen `Three.js` / `React Three Fiber` hexagonal shield intro on new sessions (`sessionStorage`), with a **Skip** button, `prefers-reduced-motion` handling, WebGL error boundary, and replay via `/?intro=true`.
- **Dark Technical UI**: Obsidian background, dot-matrix overlay, neon-lime accents, corner-bracketed cards, responsive layouts, and accessible focus states.
- **3D X-Ray Result View**: Interactive 3D layered inspection view toggleable from the result page.

---

## Tech Stack

### Frontend (`QRTrust/frontend`)
- **Framework**: React `^19.2.8`, Vite `^8.3.0`, React Router `^7.18.4`
- **3D Graphics**: Three.js `^0.186.1`, `@react-three/fiber` `^9.8.1`, `@react-three/drei` `^10.7.9`
- **QR Decoding**: `html5-qrcode` `^2.3.8` (including bundled `zxing-js` decoder) + native `BarcodeDetector` API (when available)
- **HTTP & Visualization**: Axios `^1.20.0`, Recharts `^3.10.1`, `lucide-react` `^1.52.0`
- **Tooling**: `oxlint` `^1.81.0`, `terser` `^5.51.2`, `vite-plugin-pwa` `^2.0.0`

### Backend (`QRTrust/backend`)
- **Runtime & Framework**: Node.js `>= 20.0.0`, Express `^4.21.2`
- **Database**: MongoDB with Mongoose `^8.9.5` (replica set required for transactions)
- **Security & Auth**: `helmet` `^8.0.0`, `cors` `^2.8.5`, `express-rate-limit` `^7.5.0`, `ipaddr.js` `^2.2.0`, `bcrypt` `^5.1.1`, `jsonwebtoken` `^9.0.2`
- **Config**: `dotenv` `^16.4.7`
- **Testing**: Built-in Node.js test runner (`node --test --test-concurrency=1`)

---

## Project Structure

```text
QRTrust/
├── backend/
│   ├── app.js                 # Express app setup (Helmet, CORS, rate limit, routes)
│   ├── server.js              # Server entrypoint & MongoDB bootstrap
│   ├── config/                # Environment validation & DB connection
│   ├── controllers/           # Thin HTTP controllers (scan, report, auth, admin)
│   ├── middleware/            # Auth, role checks, rate limits, per-route body limits
│   ├── models/                # Mongoose schemas, constants, validators
│   ├── routes/                # Express route modules (/scan, /reports, /auth, /admin)
│   ├── scripts/               # createAdmin.js, testMongo.js
│   ├── services/              # analysisService, urlService, upiService, textAnalysis,
│   │                          # riskService, reputationService, ssrfDetector,
│   │                          # heuristicService, llmService, scanView, auditService, etc.
│   ├── tests/                 # Unit, integration, schema, and security tests
│   ├── utils/                 # Shared backend helpers
│   ├── .env.example           # Environment variable template (no real secrets)
│   └── README.md              # Detailed backend documentation
└── frontend/
    ├── public/                # Static assets & icons
    ├── src/
    │   ├── components/        # Navbar, QRReader, ReportModal, RiskCard, UI primitives,
    │   │   ├── 3d/            # Global3DScene, SecurityCore, ScanBeam, ParticleField, SecurityXRay
    │   │   ├── dashboard/     # Dashboard charts, KPI cards, activity panels
    │   │   ├── intro/         # Cinematic3DIntro, IntroHexagon, IntroCamera
    │   │   ├── result/        # Result shells & payload views (URL, UPI, TEXT, WIFI, UNKNOWN)
    │   │   └── ui/            # Button, Card, Badge, Input & tokens
    │   ├── context/           # AuthContext, ToastContext, sceneStore
    │   ├── pages/             # Home, Scanner, Analysis, Result, History, Reports,
    │   │                      # Dashboard, Profile, Login, Register, Admin*
    │   ├── services/          # API client, scanService, reportService, authService, adminService
    │   └── utils/             # qrDecoder.js (BarcodeDetector + ZXing multi-pass decoder)
    ├── vite.config.js         # Vite & PWA configuration
    ├── vercel.json            # SPA rewrite config for deployment
    └── README.md              # Detailed frontend documentation
```

---

## Installation & Setup Instructions

### Prerequisites
- **Node.js** `>= 20.0.0`
- **MongoDB** running as a replica set (transactions are used for admin bootstrap and the last-admin guard)

For local development, start a single-node replica set named `rs0`:
```bash
mongod --replSet rs0 --dbpath <your-db-directory>
```
Initialize it once in `mongosh`:
```bash
mongosh --eval "rs.initiate()"
```

### 1. Backend Setup

```bash
cd QRTrust/backend
npm ci
cp .env.example .env
```

Edit `.env` with your own values (**never commit `.env`**):

| Variable | Description |
| :--- | :--- |
| `NODE_ENV` | `development` or `production` |
| `PORT` | Backend listening port (template default: `4000`) |
| `MONGODB_URI` | Replica set URI (in dev/test, host must be `localhost`, `127.0.0.1`, or `::1`) |
| `JWT_SECRET` | Random secret, minimum 32 characters (generate via Node `crypto.randomBytes(48).toString('hex')`) |
| `BCRYPT_ROUNDS` | Cost factor between `10` and `15` (template default: `12`) |
| `CORS_ORIGINS` | Comma-separated exact allowed frontend origins (`*` is rejected) |
| `RATE_LIMIT_WINDOW_MS` | Global rate-limit window in ms (template default: `60000`) |
| `RATE_LIMIT_MAX` | Max requests per IP per window (template default: `120`) |
| `TRUST_PROXY` | Trusted reverse-proxy hop count `0–3` (default `0`; e.g., `1` behind Render) |
| `LLM_ENABLED` | `true` or `false` (default `false`) |
| `LLM_PROVIDER` | Optional: `openai`, `together`, `mistral`, `openai-compatible`, or `gemini` |
| `LLM_MODEL` | Optional model identifier for the chosen provider |
| `LLM_API_KEY` | Optional API key (sent only in HTTP headers; never commit) |
| `LLM_BASE_URL` | Required only when `LLM_PROVIDER=openai-compatible` (HTTPS endpoint) |
| `LLM_TIMEOUT_MS` | Optional timeout in ms (template default: `8000`) |

Start the backend:
```bash
npm run dev    # development (node --watch server.js)
npm start      # production (node server.js)
```

Create an initial admin account (interactive script):
```bash
npm run create-admin
```

### 2. Frontend Setup

```bash
cd QRTrust/frontend
npm install
```

Create a local `.env` file in `QRTrust/frontend/` pointing to your running backend API (replace `<backend-port>` with your configured port):
```env
VITE_API_BASE_URL=http://localhost:<backend-port>/api
```

Start the frontend development server:
```bash
npm run dev
```
Open the local URL printed by Vite in your terminal.

---

## Usage Guide

1. **Entrance & Landing Page (`/`)**: Watch or click **Skip** on the 3D entrance transition to view the homepage. Replay anytime with `/?intro=true`.
2. **Inspect a Target (`/scanner`)**:
   - **Manual URL**: Paste a URL into **CHECK A URL** and press Enter or click **ANALYZE URL**. (Quick demo chips are provided for testing.)
   - **Camera Scan**: Grant camera permission and align the QR code inside the reticle. Use **Switch Camera** if multiple cameras are detected.
   - **Upload Image**: Click **Upload Image** to scan a saved QR screenshot or photo.
3. **Analysis Pipeline (`/analysis/:id`)**: Tracks payload classification, redirect inspection, threat-intelligence checks, and signal evaluation until the backend responds.
4. **Review Results (`/result`)**: View the deterministic risk level, explanation, evidence logs, final destination/redirect chain (when present), and recommended action policy. Toggle **X-RAY MODE** for the 3D inspection view, or click **REPORT THREAT** to flag a suspicious or misclassified payload.
5. **Admin Management (`/login` → `/admin*`)**: Authenticated `ADMIN` users can review submitted reports, manage active `ThreatIndicator` records, browse scan records, and audit system events.

---

## API Overview

| Method | Endpoint | Access | Notes |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/scan/analyze` | Public | Body: `{ "payload": "<string>" }` (alias: `qr_data`, not both); 8 KB limit |
| `GET` | `/api/scan/:id` | Public | Reduced public view of a scan (strips sensitive details & indicator IDs) |
| `POST` | `/api/reports` | Public | Anonymous threat report submission; 2 KB limit |
| `GET` | `/api/reports` | Public | Lists reports |
| `POST` | `/api/auth/login` | Public (Admin auth) | Body: `{ "adminId": "<ObjectId>", "password": "<string>" }`; 512 B limit |
| `POST` | `/api/auth/logout` | Authenticated | Records logout audit event |
| `GET` | `/api/admin/scans` | `ADMIN` | Paginated scan list (full view) |
| `GET` | `/api/admin/audit` / `/:id` | `ADMIN` | Read-only audit event logs |
| `GET` | `/api/admin/reports` / `/:id` | `ADMIN` | List/inspect reports |
| `PATCH` | `/api/admin/reports/:id` | `ADMIN` | Review report status; 512 B limit |
| `POST` | `/api/admin/reports/:id/action` | `ADMIN` | Perform report action; 512 B limit |
| `GET` | `/api/admin/threats` / `/:id` | `ADMIN` | List/inspect threat indicators |
| `POST` | `/api/admin/threats` | `ADMIN` | Create/upsert threat indicator; 2 KB limit |
| `PATCH` | `/api/admin/threats/:id` | `ADMIN` | Update threat indicator; 2 KB limit |
| `DELETE` | `/api/admin/threats/:id` | `ADMIN` | Soft-disable threat indicator |

---

## Security & Risk Model

### Risk Levels & Score Bands (`QRTrust/backend/models/constants.js`)
- `NO_KNOWN_INDICATORS`: `0 <= score < 20`
- `SUSPICIOUS`: `20 <= score < 80`
- `CONFIRMED_THREAT`: `80 <= score <= 100` (requires qualifying verified, high-confidence, active indicator)
- `UNKNOWN`, `UNAVAILABLE`, `INVALID`: `riskScore` is `null` (never silently converted to safe)

### Hardening Controls
- **No Global Body Parser**: Each route mounts its own strict JSON body size limiter (`scan` 8 KB, `threat`/`report` 2 KB, `login`/`review` 512 B).
- **SSRF & Network Limits** (`middleware/validationMiddleware.js`): Only ports `80` (`http:`) and `443` (`https:`) are allowed; max `7` redirects; `16 KB` header cap; `50 KB` decompressed body cap (`64 KB` raw); `3 s` hop inactivity timeout; `8 s` per-hop cap; `20 s` total inspection timeout.
- **HTTP Hardening**: Helmet headers, explicit CORS origin allowlist (`*` rejected), and global + endpoint-specific rate limiting.
- **Sensitive Data Handling**: Real `.env` files, API keys, local MongoDB data, backup archives, and secrets are never intended to be committed to source control.

---

## Testing & Verification

### Backend
```bash
cd QRTrust/backend
npm test          # runs Node.js unit & integration tests
npm run test:mongo # runs MongoDB-backed tests (use a separate test DB containing "test")
```

### Frontend
```bash
cd QRTrust/frontend
npm run lint      # oxlint static analysis
npm run build     # production Vite build
```

---

## Conclusion

QRTrust delivers a security-first approach to QR code and URL interaction by moving trust decisions out of blind user clicks and into an inspectable, deterministic verification pipeline. With unified manual URL checking, multi-strategy QR decoding, strict server-side risk evaluation, SSRF/network guardrails, and admin-managed threat intelligence, it provides a practical foundation for safer everyday QR scanning and security demonstrations.

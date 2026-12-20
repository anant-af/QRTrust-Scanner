# QRTrust — Context-Aware QR Security System

QRTrust is a full-stack cybersecurity platform that inspects QR codes and URLs **before** you open or pay through them. A QR image itself is never treated as proof of safety—QRTrust decodes the payload, analyzes its destination and context signals, cross-checks internal threat indicators, and returns a deterministic risk verdict with supporting evidence.

---

## Features

- **Unified Security Inspection Hub**
  - **Manual URL Check**: Paste any HTTP/HTTPS URL to analyze its destination and redirects without automatically opening it.
  - **Live Camera QR Scanner**: Uses native `BarcodeDetector` (when supported) with undistorted `ZXing` (`TRY_HARDER`), inverted/dark-mode, glare, and mirrored-frame fallbacks.
  - **QR Image Upload**: Decodes uploaded QR images and tightly cropped screenshots with quiet-zone padding.
- **Multi-Payload Classification & Analysis**
  - **URL**: Redirect tracing, heuristic screening, SSRF protection, and threat indicator lookup.
  - **UPI / Payments**: URI parsing, VPA verification, and suspicious-pattern checks.
  - **Plain Text & Wi-Fi**: Content inspection for embedded URLs/VPAs and unsafe strings.
- **Deterministic Risk Engine**
  - Produces `riskScore`, `riskLevel`, and structured evidence logs.
  - Optional advisory LLM explanation layer (`LLM_ENABLED=false` by default) that never overrides the deterministic risk verdict.
- **Community Threat Reporting & Admin Review**
  - Users can report suspicious or falsely-safe QR codes/URLs.
  - Admin endpoints support reviewing reports, managing active `ThreatIndicator` records, viewing scans, and checking audit logs.
- **Cinematic 3D Interface**
  - Pre-website 3D entrance transition (`Three.js` / `React Three Fiber`) with `Skip`, `prefers-reduced-motion` support, and automatic WebGL fallback.
  - Dark obsidian & neon-lime technical UI across landing, scanner, analysis pipeline, and result views.

---

## Tech Stack

- **Frontend**: React 19, Vite 8, React Router 7, Three.js / React Three Fiber / Drei, Lucide Icons, `html5-qrcode` / ZXing, Recharts, Axios
- **Backend**: Node.js (>=20), Express 4, MongoDB + Mongoose 8 (replica set required for transactions), Helmet, CORS, `express-rate-limit`, `bcrypt`, `jsonwebtoken`

---

## Project Structure

```text
QRTrust/
├── frontend/   # React (Vite) web app: 3D intro, scanner, analysis, results, admin UI
│               # See QRTrust/frontend/README.md
└── backend/    # Express API, security-analysis services, Mongoose models, tests
                # See QRTrust/backend/README.md
```

---

## Quick Start

### Prerequisites
- **Node.js** `>= 20`
- **MongoDB** running as a replica set (e.g., single-node `rs0` for local development)

### 1. Backend Setup

```bash
cd QRTrust/backend
npm ci
cp .env.example .env
```

Fill in the required values in `.env` (never commit `.env`):
- `MONGODB_URI` — e.g. `mongodb://127.0.0.1:27017/qrtrust?replicaSet=rs0`
- `JWT_SECRET` — generate a strong random secret (minimum 32 characters):
  ```bash
  node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
  ```
- `CORS_ORIGINS` — e.g. `http://localhost:5173`
- Optional: `LLM_ENABLED`, `LLM_PROVIDER`, `LLM_MODEL`, `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_TIMEOUT_MS`

Start the backend:
```bash
npm run dev
```
The API listens on `http://localhost:4000` by default.

### 2. Frontend Setup

```bash
cd QRTrust/frontend
npm install
```

Set the API base URL in `QRTrust/frontend/.env` (optional; defaults to local dev):
```env
VITE_API_BASE_URL=http://localhost:4000/api
```

Start the frontend:
```bash
npm run dev
```
Open the local URL printed by Vite in your terminal (by default `http://localhost:<port>`). Append `/?intro=true` to replay the 3D entrance transition.

---

## Key API Endpoints

| Method | Endpoint | Access | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/scan/analyze` | Public | Analyze a decoded QR or URL payload (`{ "payload": "..." }`) |
| `GET` | `/api/scan/:id` | Public | Fetch the reduced public view of a scan result |
| `POST` | `/api/reports` | Public | Submit an anonymous threat report |
| `GET` | `/api/reports` | Public | List submitted reports |
| `POST` | `/api/auth/login` | Admin | Authenticate with `{ adminId, password }` |
| `POST` | `/api/auth/logout` | Admin | Record logout audit event |
| `*` | `/api/admin/*` | Admin | Manage scans, reports, threat indicators, and audit logs |

---

## Security Notes

- **Never commit real credentials, `.env` files, private keys, or local database dumps.**
- Entered URLs are treated as untrusted input and are never automatically navigated to.
- Per-route JSON body size limits are enforced in the backend (`scan` 8 KB, `threat`/`report` 2 KB, `login`/`review` 512 B).
- Rate limiting, Helmet security headers, and strict CORS origin allowlists are enabled by default.
- SSRF guards block requests to private/loopback/internal IP ranges during URL inspection.

---

## Verification & Testing

- **Backend unit tests**:
  ```bash
  cd QRTrust/backend
  npm test
  ```
- **Frontend lint & build**:
  ```bash
  cd QRTrust/frontend
  npm run lint
  npm run build
  ```

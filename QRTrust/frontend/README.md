# QR Trust Frontend

QR Trust is a cybersecurity platform designed to protect users from malicious QR codes. It scans, analyzes, and categorizes untrusted QR payloads before execution. It acts as a protective layer intercepting potentially harmful links, imposter payment requests, and dangerous configurations.

This repository contains the frontend application for QR Trust, built using modern web technologies focusing on performance, security, and a premium 3D/WebGL user experience.

## Features
- **Intelligent QR Scanning**: Real-time camera integration with `html5-qrcode` to scan codes safely.
- **Deep Threat Analysis**: Categorizes scan results (URL, UPI, Wifi, Contact, Email, Text) and identifies potential phishing or malware vectors.
- **Threat Intelligence Management**: Admin capabilities for managing indicators of compromise (Domains, URLs, UPI IDs).
- **User Reporting System**: End-to-end user reporting for suspicious links or fake payment recipients.
- **Security Operations Dashboard**: Dedicated `/admin` route providing real-time telemetry, threat metrics, and system health status.
- **3D/WebGL Threat Visualization**: Interactive and premium visualization experiences for scanning logic using `three.js` and React Three Fiber.
- **Cybersecurity UX Design**: Glassmorphism, tailored color palettes, and clear security warnings (UNKNOWN is never SAFE) for a trustworthy user experience.

## Tech Stack
- **Core**: React 19, React Router DOM v7
- **Build Tool**: Vite v8
- **Styling**: Vanilla CSS, Modern CSS variables and media queries
- **3D Visualization**: Three.js, `@react-three/fiber`, `@react-three/drei`
- **QR Scanner**: `html5-qrcode`
- **Icons**: `lucide-react`
- **Network & API**: Axios (with centralized services and interceptors)
- **Deployment**: Vercel (via `vercel.json` rewrite configuration)
- **Code Quality**: Oxlint

## Architecture
QR Trust frontend uses a layered architecture designed for scalability, security, and rich visual interaction:
1. **Presentation Layer**: Built with React 19 functional components and CSS modules/variables for a premium "Cybersecurity/Dark" aesthetic.
2. **WebGL/3D Layer**: Managed by `sceneStore.js` utilizing an External Store pattern to separate 3D state from React renders. `Global3DScene.jsx` handles global persistent WebGL visuals across routes, falling back to CSS gradients gracefully on context loss via a dedicated `SceneErrorBoundary`.
3. **Context Layer**: React Context provides global state for Authentication and Toast notifications.
4. **Service Layer**: HTTP calls are abstracted away in `src/services/`. Axios is configured with base URLs and interceptors. For demonstration and resilience, these services implement mock-adapters that simulate a backend when the real network is unavailable or returns errors.
5. **Security Boundaries**: Input sanitization via `dompurify` and rigorous payload parsing (URL vs UPI vs Text) ensures untrusted data is never evaluated as code.

## Folder Structure
```
src/
├── assets/          # Static assets (images, fonts, etc.)
├── components/      # Reusable UI components (Navbar, Modals, Results, 3D Canvas)
├── context/         # React context providers + scene store (AuthContext, ToastContext, sceneStore)
├── hooks/           # Custom React hooks
├── pages/           # Route-level page components (Scanner, Analysis, Result, Admin)
├── services/        # Centralized API logic (api.js, authService.js, scanService.js, etc.)
├── styles/          # Global CSS and CSS modules
├── utils/           # Helper functions and formatters
├── App.jsx          # Main application component and routing configuration
└── main.jsx         # React application entry point
```

## Routes
| Route | Description | Access |
|-------|-------------|--------|
| `/` | Landing page / Home | Public |
| `/login` | User and Admin authentication | Public |
| `/register` | User registration | Public |
| `/scanner` | Core QR scanning interface | Protected |
| `/analysis/:id` | Real-time threat analysis view | Protected |
| `/result` | Detailed scan outcome and categorization | Protected |
| `/history` | User's past scans | Protected |
| `/reports` | User's submitted threat reports | Protected |
| `/dashboard` | User's personal security dashboard | Protected |
| `/admin` | Admin threat dashboard (KPIs) | Admin |
| `/admin/reports` | Admin review of user reports | Admin |
| `/admin/threats` | Admin threat indicator management | Admin |
| `/admin/health` | System health & telemetry view | Admin |

## Environment Variables
Create a `.env` file in the root directory for local development:
```env
VITE_API_BASE_URL=http://localhost:5000/api
```
- Only non-secret configuration variables should be present in the frontend environment configuration. Do not commit `.env` or sensitive API keys.
- **Mock Mode**: The application is built with mock adapters within the service layer (`src/services/`). If the backend (e.g., `VITE_API_BASE_URL`) is unreachable, the network interceptor falls back to graceful mock responses.

## Installation & Development
1. **Clone the repository:**
   ```bash
   git clone <repository_url>
   cd "QR Trust Frontend"
   ```
2. **Install dependencies:**
   ```bash
   npm install
   ```
3. **Run the development server:**
   ```bash
   npm run dev
   ```

## Production Build & Vercel Deployment
To create a production-ready build:
```bash
npm run build
```
This command compiles and optimizes the React application using Vite into the `dist/` directory.

### Vercel Deployment
The project is configured for deployment on Vercel. 
The `vercel.json` handles deep-link routing (SPA fallback):
```json
{
  "rewrites": [{ "source": "/(.*)", "destination": "/index.html" }]
}
```

## Security Considerations
- **Untrusted Payloads**: The frontend treats all QR data as untrusted. Payloads are never executed directly (e.g., auto-redirects are disabled).
- **Payment Execution**: QR Trust **does not execute payments**. It only extracts payment URIs and validates them.
- **API Failure States**: Handled gracefully. If backend systems or ML threat intelligence services fail, the application falls back safely without executing the payload.
- **Camera Permissions**: The application requires explicit camera permissions. `html5-qrcode` manages streams safely and cleans up hardware tracks on component unmount.
- **Authentication**: JWT tokens are used for authentication. The frontend clears tokens on `401`/`403` HTTP responses and redirects the user safely.
- **Secrets**: No secrets are committed to the source code. Use `import.meta.env` exclusively.

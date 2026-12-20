# QRTrust — Context-Aware QR Security System

MERN stack: React frontend, Node.js + Express backend, MongoDB/Mongoose.

```
QRTrust/
|-- frontend/   React (Vite) app: scanner, result, history, admin UI  -> see frontend/README.md
|-- backend/    Express API, security-analysis services, Mongoose models -> see backend/README.md
`-- README.md
```

Layout follows "QRTrust Project Structure & Folder Architecture". Core principle: QRTrust
analyzes the destination or action *before* the user proceeds; the QR image is never
treated as proof of safety.

Quick start
- Backend: `cd backend && npm ci && cp .env.example .env` (fill in `MONGODB_URI`, `JWT_SECRET`), then `npm start`; tests: `npm test`.
- Frontend: `cd frontend && npm install && npm run dev`.

See `ORGANIZATION_REPORT.md` (next to this folder in the ZIP) for the file-by-file mapping and known gaps.

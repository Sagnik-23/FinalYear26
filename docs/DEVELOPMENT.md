# Development Guide

## Prerequisites

- **OS:** Windows 10/11 (x64) for full Electron + Authenticode helper functionality.
- **Node.js:** v20+ recommended (verified on `v24.19.0`).
- **npm:** Included with Node.js (verified on `11.17.0`).
- **Database:** PostgreSQL instance (e.g., Neon) for running the backend API.
- **Authenticode helper compiler (Windows only):** Built-in .NET Framework 4.x `csc.exe` at `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`.

---

## Environment Configuration

Copy the tracked example templates and fill in your local values. **Never commit `.env` or `.env.local` files.**

### Backend (`backend/.env`)
```powershell
Copy-Item backend\.env.example backend\.env
```
Required variables defined in `backend/.env.example`:
- `PORT` (default `5000`)
- `NODE_ENV` (`development` / `production`)
- `DATABASE_URL` (PostgreSQL connection string)
- `JWT_SECRET` (minimum 32 cryptographically random characters recommended)
- `JWT_EXPIRES_IN` (e.g., `7d`)
- `CORS_ORIGINS` (comma-separated origins, e.g., `http://localhost:3000`)
- `MAX_UPLOAD_SIZE_MB` (default `20`)
- `SAMPLE_STORAGE_DIR` (default `quarantine`, outside `src/`)
- `KEEP_UPLOADED_SAMPLES` (`false` unless an isolated sandbox worker needs them)

### Frontend (`frontend/.env.local`)
```powershell
Copy-Item frontend\.env.example frontend\.env.local
```
- `NEXT_PUBLIC_API_URL` (default `http://localhost:5000/api`)

Desktop (`desktop/`) requires **no** `.env` file and must never store backend secrets.

---

## Installation

Install dependencies separately in each package:

```powershell
npm --prefix backend install
npm --prefix frontend install
npm --prefix desktop install
```

---

## Database Migrations (Backend)

Using Drizzle Kit scripts from `backend/package.json`:

```powershell
# Generate a new migration after schema edits
npm --prefix backend run db:generate

# Apply pending migrations to DATABASE_URL
npm --prefix backend run db:migrate
```

---

## Running in Development

Start each process in its own terminal:

```powershell
# Terminal 1 — Backend API (http://localhost:5000)
npm --prefix backend run dev

# Terminal 2 — Frontend Next.js dev server (http://localhost:3000)
npm --prefix frontend run dev

# Terminal 3 — Build desktop TypeScript + Authenticode helper and launch Electron
npm --prefix desktop run dev
```

On Windows, `desktop` defaults to `http://localhost:3000` to match the backend's default `CORS_ORIGINS`.

---

## Troubleshooting

- **Login/Register fails with network/CORS error in Electron:** Ensure `frontend` is accessed via `http://localhost:3000` (not `127.0.0.1`) and that `backend/.env` includes `http://localhost:3000` in `CORS_ORIGINS`.
- **`csc.exe` not found during `desktop` build:** Confirm `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe` exists on Windows. On non-Windows hosts, compilation is skipped and signature verification reports `unavailable`.
- **Notifications do not appear in Windows dev mode:** Check Windows Notification Settings and Focus Assist. If native toasts are suppressed, PE Guardian logs the failure and displays alerts in the `/monitoring` in-app panel.
- **No database needed for local desktop scanning:** The Local Analysis Agent, folder monitoring, quarantine, and Authenticode inspection operate fully offline without starting the backend or connecting to PostgreSQL.

# PE Guardian Architecture

PE Guardian uses a **split architecture** separating local, secret-free static PE analysis on the user's Windows machine from the hosted Express/PostgreSQL web API used for accounts and persisted analysis history.

## System Diagram

```mermaid
flowchart TB
  subgraph Desktop["Electron Desktop App (Windows)"]
    Renderer["Next.js Renderer (Static Export / Dev Server)"]
    Preload["Preload Bridge (contextIsolation: true, sandbox: true)"]
    Main["Electron Main Process (Menu, Dialogs, IPC Validation)"]
    StaticSrv["Loopback Static Server (127.0.0.1:0, packaged only)"]
    Monitor["FolderMonitorService (fs.watch, debounce, bounded queue)"]
    Quarantine["QuarantineManager (userData, SHA-256, crash recovery)"]
    Agent["Local Analysis Agent (utilityProcess + MessagePort IPC)"]
    PE["Pure-JS PE Parser + heuristic-v1"]
    Score["evidence-v2 Threat Scoring"]
    SigHelper["pe-guardian-sigcheck.exe (WinVerifyTrust / CryptQueryObject)"]

    Renderer <--> Preload
    Preload <--> Main
    StaticSrv -. serves resources/web .-> Renderer
    Main --> Monitor
    Main --> Quarantine
    Main <-->|"per-session token"| Agent
    Monitor --> Agent
    Agent --> PE
    Agent --> SigHelper
    Agent --> Score
  end

  subgraph Hosted["Hosted / Local Web Backend"]
    API["Express 5 REST API (JWT, CORS, Rate Limit, Multer)"]
    DB["PostgreSQL / Neon (Drizzle ORM)"]
    API --> DB
  end

  Renderer <-->|"HTTPS / Bearer JWT"| API
```

---

## Component Responsibilities

### Frontend (`frontend/`)
- Next.js 16.4.5 (App Router, React 19, Tailwind CSS 4).
- Supports two build modes:
  - **Standard web build** (`npm run build`) for browser deployment.
  - **Desktop static export** (`DESKTOP_EXPORT=1`, `npm run build:desktop`) outputting `frontend/out/` for packaged Electron.
- Desktop-only pages (`/scan`, `/monitoring`, `/quarantine`) detect `window.peGuardianDesktop` and degrade cleanly with helpful messages in ordinary browsers.

### Electron Desktop Shell (`desktop/src/`)
- **`main.ts`:** Creates hardened `BrowserWindow`, registers validated IPC handlers, sets Windows `AppUserModelID`, manages native dialogs/notifications, and coordinates graceful shutdown.
- **`preload.ts`:** Exposes a narrow typed API via `contextBridge` with zero unrestricted Node/filesystem/shell access.
- **`staticServer.ts`:** Serves exported `resources/web/` assets on `127.0.0.1:0` when packaged, blocking path traversal.
- **`menu.ts` & `config.ts`:** Native `File`, `View`, and `Help` menus (DevTools/Reload in dev only) and origin/URL validation.
- **`agentManager.ts`:** Spawns and monitors the isolated `utilityProcess` agent, issues a fresh 32-byte per-session token, enforces a `30 s` scan timeout, and handles unexpected exits.

### Local Analysis Agent (`desktop/src/agentWorker.ts`)
- Reuses `backend/src/utils/peParser.js`, `backend/src/services/peAnalyser.service.js`, and `backend/src/services/mlInference.service.js` directly (zero duplication; packaged under `resources/analysis/`).
- Contains zero database credentials, zero JWT secrets, and zero Express/`bcrypt` dependencies.
- Orchestrates read-only file inspection, SHA-256/SHA-1/MD5 hashing, PE parsing, `heuristic-v1` attribution, `signatureInspector.ts`, and `threatScoring.ts`.

### Authenticode Helper (`desktop/tools/pe-guardian-sigcheck.cs` & `desktop/src/signatureInspector.ts`)
- Compiled C# Win32 helper calling `WinVerifyTrust` (`WTD_CACHE_ONLY_URL_RETRIEVAL` + `WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT`, with Pass 2 offline fallback) and `CryptQueryObject`.
- Invoked strictly via `execFile` (`shell: false`, `windowsHide: true`, `5000 ms` timeout) only on valid PE files.
- Never executes target PE files or initiates outbound network requests.

### Threat Scoring (`desktop/src/threatScoring.ts`)
- Implements `evidence-v2` with separated outputs (`detectionStatus`, `softwareCategory`, `malwareClass`, `riskScore` 0–100, qualitative `confidenceLevel`, `severity`, `classificationRationale`, `contradictorySignals`, `evidence[]`).
- Deduplicates correlated indicator groups (`100%` strongest + `20%` each additional) and treats Authenticode signatures as contextual evidence only (`0` risk-score reduction for valid/trusted signatures; `0` penalty for unsigned files).

### Folder Monitoring (`desktop/src/folderMonitor.ts`)
- Persists monitored folders and preferences under `userData/monitoring-config.json`.
- Blocks Windows system directories, overlapping paths, and symlinks/junctions escaping monitored roots.
- Debounces bursts, verifies 2-step `lstat` stability, enforces bounded queue/concurrency, deduplicates unchanged SHA-256 content, and provides in-app alert fallbacks when native toasts are unavailable.

### Quarantine Manager (`desktop/src/quarantineManager.ts`)
- Explicit user-initiated quarantine only, stored under Electron `userData`.
- Verifies SHA-256 before/after copy and restoration, uses backup-protected overwrites, tracks `status: "restoring"` for startup crash recovery, and requires explicit confirmation for permanent deletion.

### Backend API (`backend/`)
- Express 5 REST API with Drizzle ORM targeting PostgreSQL / Neon.
- Provides user registration/login (`bcrypt` + HS256 JWT), rate limiting, strict CORS allowlist, per-user ownership/IDOR checks, upload magic-byte checks, and persisted PE analysis history.
- Database credentials and `JWT_SECRET` live **only** on the backend server.

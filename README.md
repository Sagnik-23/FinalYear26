# PE Guardian

PE Guardian is a Windows desktop and web-based **static Portable Executable (PE) malware-analysis application**. It helps users inspect Windows binaries (`.exe`, `.dll`, `.sys`) safely and read-only — without executing suspicious files — using PE structure parsing, heuristic threat scoring, offline Authenticode signature intelligence, real-time selected-folder monitoring, and user-controlled quarantine.

> **Important:** PE Guardian currently performs **static analysis only**. It does not execute suspicious files and does **not** yet include an isolated dynamic malware sandbox. Dynamic VM-based analysis is planned for a future phase.

---

## Key Features

### Implemented
- **Local Desktop PE Scanner (Electron):** Native Windows file picker backed by an isolated Electron `utilityProcess` analysis agent over private `MessagePort` IPC (no open localhost TCP port, zero database credentials or JWT secrets on the client).
- **PE32 / PE32+ Static Analysis:** Parses DOS/COFF/Optional headers, sections, Shannon entropy, W^X (writable + executable) violations, imports, timestamps, and 37 flagged Win32 APIs, with strict bounds checks for malformed binaries.
- **Cryptographic Hashing:** Calculates MD5, SHA-1, and SHA-256 (primary identifier).
- **Evidence-Based Threat Assessment (`evidence-v2`):** Separates `detectionStatus`, `softwareCategory`, `malwareClass`, `riskScore` (0–100 heuristic score, **not** a probability), qualitative `confidenceLevel`, `severity`, `classificationRationale`, `contradictorySignals`, and deduplicated `evidence[]`. Distinguishes dual-use/RMM capability profiles from corroborated malicious indicators.
- **Rule-Based Family Attribution (`heuristic-v1`):** EMBER-inspired numeric feature summary with deterministic rule attributions (explicitly flagged `isTrainedModel: false`).
- **Offline Authenticode Signature Intelligence:** Read-only Windows `WinVerifyTrust` + `CryptQueryObject` helper (`pe-guardian-sigcheck.exe`) using `WTD_CACHE_ONLY_URL_RETRIEVAL` to verify embedded signatures, chain trust, timestamps, and offline cache-only revocation status without outbound network requests.
- **Real-Time Folder Monitoring:** Watches user-selected folders with `fs.watch`, debounce, 2-step `lstat` stability checks, bounded concurrency/queues, SHA-256 deduplication, symlink/junction protection, and persistent configuration.
- **User-Controlled Quarantine & Restoration:** Reversible quarantine stored under Electron `userData` with explicit confirmation dialogs, false-positive warnings, SHA-256 verification before/after moves, crash recovery for interrupted restores, conflict protection, and explicit permanent-delete confirmation. Never quarantines or deletes automatically.
- **Web Application & Hosted API:** Next.js frontend and Express 5 + Drizzle ORM + PostgreSQL (Neon) backend with JWT authentication, per-user ownership/IDOR checks, upload magic-byte validation, and rate limiting.
- **Standalone Windows Packaging:** NSIS x64 installer via `electron-builder` bundling the static frontend export, pure-JS static analysis modules, and Authenticode helper with zero `.env` files or secrets.

### Planned (Not Yet Implemented)
- Isolated Windows VM-based dynamic malware sandbox and controlled sample transfer.
- Process, registry, filesystem, and network behavior telemetry.
- Trained ML model service (e.g., EMBER / BODMAS with genuine `shap.TreeExplainer`).
- Catalog (`.cat`) signature lookup for Windows system binaries.
- Code signing for the PE Guardian installer itself.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Desktop Shell** | Electron 45, TypeScript 5.9, `electron-builder` (NSIS x64) |
| **Local Analysis Agent** | Electron `utilityProcess`, Node.js, pure-JS PE parser (`backend/src/utils/peParser.js`), compiled C# Win32 helper (`WinVerifyTrust` / `CryptQueryObject`) |
| **Frontend** | Next.js 16.4.5 (App Router, Turbopack, optional static export), React 19, Tailwind CSS 4, TypeScript 5.9 |
| **Backend API** | Node.js, Express 5, Drizzle ORM, PostgreSQL / Neon, `bcrypt`, `jsonwebtoken`, `helmet`, `multer` |

---

## High-Level Architecture

PE Guardian uses a **split architecture**:
- **Local desktop analysis** (file scanning, folder monitoring, Authenticode inspection, quarantine) runs entirely offline inside the Electron main process, isolated `utilityProcess` agent, and read-only Win32 helper.
- **Hosted web API** handles user accounts, JWT authentication, and persisted analysis history in PostgreSQL.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full component diagram and security boundaries.

---

## Quick Start

Detailed prerequisites, environment variables, and troubleshooting are documented in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

```powershell
# 1. Backend API (requires backend/.env copied from backend/.env.example)
cd backend
npm install
npm run dev

# 2. Frontend web app (requires frontend/.env.local copied from frontend/.env.example)
cd frontend
npm install
npm run dev

# 3. Electron desktop app (in a separate terminal while frontend dev server runs)
cd desktop
npm install
npm run dev
```

---

## Standalone Windows Build

See [docs/WINDOWS_BUILD.md](docs/WINDOWS_BUILD.md) for prerequisites, helper compilation, and verification steps.

```powershell
# Export static frontend for desktop packaging
npm --prefix frontend run build:desktop

# Compile Electron + Win32 Authenticode helper and build NSIS installer
npm --prefix desktop run dist:win
```

Generated installers are written to `desktop/release/` (git-ignored and never committed).

---

## Security & Limitations

Read [SECURITY.md](SECURITY.md) before analyzing untrusted files. Key limitations:
- **Static analysis only:** No dynamic execution or sandbox isolation is implemented yet.
- **Heuristic scoring, not ML probability:** `heuristic-v1` and `evidence-v2` are deterministic rule-based engines, **not** trained ML models. No live malware dataset is included in this repository, so real-world malware recall has not been measured.
- **Embedded signatures only:** Windows system binaries that are catalog-signed (`.cat`) report `not_signed`.
- **Valid signatures do not prove safety**, and unsigned files are not automatically malicious.
- **Offline revocation:** Uncached CRL/OCSP chains honestly report `unavailable` rather than initiating outbound network requests.

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System architecture and security boundaries
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) — Local setup, environment config, and troubleshooting
- [docs/TESTING.md](docs/TESTING.md) — Automated tests, synthetic evaluation, and manual checks
- [docs/WINDOWS_BUILD.md](docs/WINDOWS_BUILD.md) — Authenticode helper build and NSIS packaging
- [docs/ROADMAP.md](docs/ROADMAP.md) — Implemented features and planned future phases
- [SECURITY.md](SECURITY.md) — Security model, sample handling, and vulnerability reporting
- [CHANGELOG.md](CHANGELOG.md) — Milestone history (Phase 1 through Phase 2.5.1)

---

## License

No repository-wide license file has been established yet. Contact the repository maintainer before redistributing or using this project outside its intended academic/evaluation scope.

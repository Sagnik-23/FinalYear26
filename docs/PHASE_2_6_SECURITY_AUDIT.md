# Phase 2.6 — Code Quality & Security Audit Report

**Repository:** `D:\Sanki\FinalYear26`  
**Branch:** `phase-2/desktop-shell` (read-only audit; no source modifications performed)  
**Date:** 2026-12-22

---

## 1. Executive Summary

A full read-only audit was conducted across all ten required areas: Electron shell, Local Analysis Agent, Folder Monitoring, Quarantine Manager, Authenticode helper, Express backend, Next.js frontend, dependencies/packaging, documentation consistency, and detection limitations.

- **Critical blockers found:** **0**
- **High runtime vulnerabilities:** **0** (all **production** `npm audit --omit=dev` checks report **0 vulnerabilities**; dev-only advisories exist under `electron-builder` and `nodemon` transitive trees).
- **Real secrets in Git working tree or history:** **0** (zero `.env` commits and zero `npg_` matches in `git log --all`). One pre-existing local configuration finding remains (`backend/.env`, git-ignored, short `JWT_SECRET`).
- **Release readiness:** **Ready for GitHub publication** after completing Stage D (CI/templates/metadata cleanup), Stage E (final regression & build verification), and Stage F (pre-publication diff review).

---

## 2. Components Inspected

- **Electron & Desktop:** `desktop/src/main.ts`, `preload.ts`, `config.ts`, `staticServer.ts`, `agentManager.ts`, `agentWorker.ts`, `folderMonitor.ts`, `quarantineManager.ts`, `signatureInspector.ts`, `threatScoring.ts`, `desktop/tools/pe-guardian-sigcheck.cs`, `desktop/tools/build-sigcheck.js`, `desktop/electron-builder.yml`, `desktop/package.json`.
- **Backend:** `backend/src/app.js`, `backend/src/config/env.js`, `backend/src/utils/peParser.js`, `backend/src/services/peAnalyser.service.js`, `backend/src/services/mlInference.service.js`, `backend/tests/security.test.js`, `backend/package.json`.
- **Frontend:** `frontend/app/scan/page.tsx`, `frontend/app/monitoring/page.tsx`, `frontend/types/desktop.d.ts`, `frontend/README.md`, `frontend/package.json`, full XSS-sink scan across all `.ts`/`.tsx`/`.js`/`.jsx` files.
- **Documentation:** `README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT.md`, `docs/TESTING.md`, `docs/WINDOWS_BUILD.md`, `docs/ROADMAP.md`.

---

## 3. Findings Summary by Severity

| Severity | Count | Summary |
|---|---|---|
| **Critical** | **0** | No critical vulnerabilities or sample-execution paths found. |
| **High** | **0** | No high-severity runtime vulnerabilities found. |
| **Medium** | **3** | (M-1) Local `backend/.env` `JWT_SECRET` length `< 32` chars; (M-2) Dev-only transitive advisories in `desktop` (`electron-builder`) and `backend` (`nodemon`); (M-3) CSP includes `'unsafe-inline'` for Next.js hydration compatibility. |
| **Low** | **5** | (L-1) `desktop/package.json` lacks `"type": "module"` and `"author"`, outdated `description`; (L-2) Static `threatScoring.ts` has no catalog (`.cat`) signature lookup; (L-3) `QuarantineManager` uses `fs.unlink` (not secure multi-pass wipe — standard SSD caveat); (L-4) `QuarantineManager` calls `fs.readFileSync` inside `recoverInterruptedRestoresSync`; (L-5) Packaged NSIS installer is unsigned (expected in dev). |
| **Informational** | **4** | (I-1) Zero trained ML models / live malware dataset in repo; (I-2) 5 unused `create-next-app` SVGs in `frontend/public/`; (I-3) `backend/tests/security.test.js` contains harmless dummy test credentials; (I-4) `frontend/app/scan` & `monitoring` interactive GUI checks pending manual Windows review. |

---

## 4. Detailed Findings & Recommended Remediations

### Medium

- **M-1 — Local `backend/.env` `JWT_SECRET` length is 20 chars**
  - **Location:** `backend/.env` (local, git-ignored; **not** tracked and **not** printed).
  - **Impact:** Below the 32-character minimum enforced by `backend/src/config/env.js` when `NODE_ENV=production`.
  - **Remediation:** Rotate locally to a 32+ character cryptographically random value before any production deployment.

- **M-2 — Dev-only transitive dependency advisories**
  - **Location:** `desktop/package-lock.json` (`10` total: `5` moderate, `5` high — **0 prod**); `backend/package-lock.json` (`2` moderate — **0 prod**).
  - **Impact:** Affects build/dev tooling (`electron-builder` / `nodemon`) only; does not affect packaged runtime or `npm audit --omit=dev`.
  - **Remediation:** Monitor upstream `electron-builder` and `nodemon` releases; avoid forced major overrides that could break packaging.

- **M-3 — CSP allows `'unsafe-inline'` in `script-src` and `style-src`**
  - **Location:** `desktop/src/config.ts` (`buildContentSecurityPolicy`).
  - **Impact:** Required for Next.js static export hydration scripts and Tailwind inline styles; mitigated by `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`, `object-src 'none'`, `frame-ancestors 'none'`, and strict `connect-src`.
  - **Remediation:** Consider nonce/hash-based CSP in a future phase if moving away from static export hydration scripts.

### Low

- **L-1 — `desktop/package.json` metadata gaps**
  - **Location:** `desktop/package.json`.
  - **Impact:** `description` still references "Phase 2.1.1", `author` is missing (`electron-builder` warning), and `"type": "module"` is absent (Node prints `MODULE_TYPELESS_PACKAGE_JSON` warnings on test runs).
  - **Remediation:** Update `description` and `author` in **Stage D** (keep CommonJS `dist/` compatibility in mind before changing `"type"`).

- **L-2 — Embedded signatures only (no `.cat` catalog lookup)**
  - **Location:** `desktop/tools/pe-guardian-sigcheck.cs`.
  - **Impact:** Catalog-signed Windows system binaries (e.g., `notepad.exe`) report `not_signed`.
  - **Remediation:** Documented in `SECURITY.md` and `docs/ROADMAP.md`; optional future enhancement.

- **L-3 — Standard file deletion in quarantine (`fs.promises.unlink`)**
  - **Location:** `desktop/src/quarantineManager.ts` (`deletePermanently`).
  - **Impact:** Removes directory entry cleanly, though OS/SSD wear-leveling means deleted bytes may remain recoverable on disk without full-disk encryption.
  - **Remediation:** Document limitation honestly (already noted in code/UI as permanent removal from vault).

- **L-4 — Synchronous `fs.readFileSync` in startup recovery**
  - **Location:** `desktop/src/quarantineManager.ts` (`sha256FileSync`).
  - **Impact:** Only runs if a previous crash left an entry in `status: "restoring"`; could briefly block main thread on very large files.
  - **Remediation:** Optional future improvement to make startup recovery async/streaming.

- **L-5 — Unsigned Windows installer**
  - **Location:** `desktop/electron-builder.yml` / `PE Guardian Setup 0.1.0.exe`.
  - **Impact:** Windows SmartScreen may warn during installation until a real code-signing certificate is configured.
  - **Remediation:** Expected for academic/development builds; sign release binaries via CI secrets when publishing publicly.

### Informational

- **I-1 — No trained ML model or live malware dataset:** Both `evidence-v2` and `heuristic-v1` are deterministic rule-based engines (`isTrainedModel: false`). Real-world malware recall cannot be claimed until evaluated on a representative dataset.
- **I-2 — Unused `create-next-app` SVGs:** `frontend/public/{file,globe,next,vercel,window}.svg` have zero references across the repository (removal candidates pending user approval).
- **I-3 — Dummy test credentials in `backend/tests/security.test.js`:** Lines 8–9 contain harmless local test literals (`test:test@127.0.0.1` and `unit-test-only-secret-value-at-least-32-chars-long`). Not real credentials.
- **I-4 — Pending manual Windows GUI check:** Headless sessions cannot visually confirm the rendered Electron UI.

---

## 5. Area-by-Area Audit Verification

1. **Electron Security (`main.ts`, `preload.ts`, `config.ts`, `staticServer.ts`):** `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, `allowRunningInsecureContent: false`, `devTools: !app.isPackaged`. Preload exposes only explicit, validated, frozen methods with opaque IDs (`selectionId`, `historyId`, `entryId`). External links restricted to `https://`; IPC sender origins validated; `setPermissionRequestHandler` denies all browser permissions; `staticServer.ts` binds to `127.0.0.1:0` with path-traversal blocking and `nosniff`.
2. **Local Analysis Agent (`agentWorker.ts`, `agentManager.ts`):** Isolated `utilityProcess` over Chromium `MessagePort` IPC (no open TCP port). 32-byte per-session token checked with `crypto.timingSafeEqual`. `lstat` rejects symlinks/directories, enforces 20 MB cap, checks post-read and post-signature metadata drift, zero DB/JWT/`bcrypt` imports, `30 s` scan timeout, and `this.child !== child` race guards on restart/exit.
3. **Folder Monitoring (`folderMonitor.ts`):** Persistent `userData/monitoring-config.json`, blocks Windows system directories and overlapping folders, `lstat` + `realpath` containment checks, debounce (`600 ms`), 2-step stability verification (`400 ms`), bounded queue (`200`) and concurrency (`2`), SHA-256 deduplication, disconnected-drive detection, 60s notification dedup, and in-app alert fallbacks.
4. **Quarantine (`quarantineManager.ts`):** Explicit user confirmation dialog with false-positive warning only. Copy → SHA-256 verify → atomic rename → manifest save → unlink. Restore verifies stored hash, writes temp file, backs up existing destination before overwrite, verifies restored hash, tracks `status: "restoring"` for crash recovery, and guards concurrent requests with `inFlightIds`.
5. **Authenticode (`pe-guardian-sigcheck.cs`, `build-sigcheck.js`, `signatureInspector.ts`):** Strictly offline (`WTD_CACHE_ONLY_URL_RETRIEVAL`), whole-chain Pass 1 + diagnostic Pass 2 fallback, strict non-root chain revocation completeness check, `CMSG_SIGNER_UNAUTH_ATTR_PARAM = 10` fixed with bounds checks, `WTD_STATEACTION_CLOSE` and native handle cleanup in `finally`, `execFile` with `shell: false`, `windowsHide: true`, `5000 ms` timeout, and strict enum validation. Trusted signatures contribute `0` risk-score reduction.
6. **Backend (`app.js`, `env.js`, tests):** `x-powered-by` disabled, `helmet`, strict CORS allowlist, `1mb` JSON/urlencoded limits, API rate limiter, safe production error masking, env validation (`JWT_SECRET >= 32` in prod). Split architecture boundary preserved.
7. **Frontend:** Zero occurrences of `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `eval(`, or `new Function(`. Desktop-only routes degrade cleanly in standard browsers.
8. **Documentation Consistency:** All commands in `docs/DEVELOPMENT.md`, `docs/TESTING.md`, and `docs/WINDOWS_BUILD.md` match actual `package.json` scripts. `README.md` and `docs/ROADMAP.md` clearly distinguish implemented features from planned Phase 3 sandbox work. Zero broken internal links (`BROKEN_LINKS=0`).

---

## 6. Items Requiring Manual Windows Verification

1. Launch the packaged installer (`PE Guardian Setup 0.1.0.exe`) on a clean Windows machine without dev servers running.
2. Visually inspect `/scan` (Digital Signature card & expandable Certificate Details) on unsigned, embedded-signed (`node.exe`), and tampered PE files.
3. Visually inspect `/monitoring` compact signature badges, expanded details, and Windows toast notification delivery.
4. Test explicit Quarantine → Restore → conflict resolution → permanent deletion confirmation dialog flows.

---

## 7. Release-Readiness Verdict

**PASS for GitHub publication preparation.** Zero critical or high runtime vulnerabilities, zero tracked or historical secrets, and strong host-isolation boundaries. Proceed to **Stage D — Small Professional Improvements** once approved.

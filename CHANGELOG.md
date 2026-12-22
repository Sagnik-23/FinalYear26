# Changelog

All notable milestones in **PE Guardian** are documented here. Descriptions reflect implemented behavior in this repository and do not imply independent third-party security certification.

## Phase 2.5.1 — Authenticode Signature Intelligence
- Added read-only Windows Authenticode inspection helper (`desktop/tools/pe-guardian-sigcheck.cs`) compiled via `.NET Framework csc.exe` (`desktop/tools/build-sigcheck.js`).
- Implemented two-pass offline `WinVerifyTrust` (`WTD_CACHE_ONLY_URL_RETRIEVAL` + `WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT`, with diagnostic Pass 2 fallback) and `CryptQueryObject` metadata extraction.
- Added strict non-root chain revocation completeness checks so `cache_checked_valid` is only reported when cached revocation verification completes.
- Fixed Win32 P/Invoke constant `CMSG_SIGNER_UNAUTH_ATTR_PARAM` (`10`) and added bounds checks in `ReadEmbeddedMetadata`.
- Integrated `signatureAssessment` into `desktop/src/signatureInspector.ts`, `desktop/src/agentWorker.ts`, and `desktop/src/threatScoring.ts` as **contextual evidence only** (removed `-12` score reduction and removed automatic `legitimate_software` verdict from signature alone).
- Added **Digital Signature (Authenticode)** card with expandable certificate details to `/scan` and compact signature badges to `/monitoring`.
- Added embedded-signature fixture tests (`desktop/tests/signature-inspector.test.js`) and enforced helper verification in `dist:win`.

## Phase 2.5 — Threat Detection Accuracy & Intelligence
- Audited the full static detection pipeline (`peParser.js` → `mlInference.service.js` → `threatScoring.ts` → UI).
- Enhanced `evidence-v2` with qualitative `confidenceLevel`, `classificationRationale`, and `contradictorySignals`.
- Stopped defaulting unclassified known-malware hash matches to `trojan` and fixed `dual_use_utility` gating for corroborated `dropper`/`backdoor` profiles.
- Populated `threatAssessmentV2` on incomplete PE parses.
- Added repeatable detection evaluation script (`desktop/tests/detection-eval.js`) and manual-vs-automatic scan consistency tests (`desktop/tests/scan-consistency.test.js`).
- Updated `/scan` and `/monitoring` to display `riskScore/100` (not `%`), qualitative heuristic confidence, rationale, and full evidence breakdown.

## Phase 2.4.1 — Stabilization (Quarantine & Notifications)
- Hardened quarantine restoration with explicit `status: "restoring"` tracking, startup crash recovery, backup-protected overwrites, and in-flight operation locks.
- Fixed Windows native toast notifications by setting `app.setAppUserModelId("com.peguardian.desktop")`, retaining active `Notification` references, adding 60-second deduplication, and logging delivery failures.
- Added `notificationsSupported` status and an in-app alerts fallback panel on `/monitoring`.

## Phase 2.4 — Quarantine & Standalone Windows Packaging
- Implemented user-controlled, reversible quarantine manager (`desktop/src/quarantineManager.ts`) under Electron `userData` with explicit confirmation dialogs, false-positive warnings, SHA-256 verification, and symlink/traversal protections.
- Added loopback static server (`desktop/src/staticServer.ts`) serving exported Next.js assets when packaged.
- Configured `electron-builder` (`desktop/electron-builder.yml`) to build a standalone NSIS x64 Windows installer bundling `frontend/out` and pure-JS static analysis modules without `.env` files or secrets.
- Added `/quarantine` UI page.

## Phase 2.3 — Threat Assessment & Real-Time Folder Monitoring
- Introduced `evidence-v2` scoring engine (`desktop/src/threatScoring.ts`) with separated verdict/category/score/confidence fields, correlated-group deduplication, single-indicator caps, and RMM/dual-use differentiation.
- Implemented user-selected real-time folder monitoring (`desktop/src/folderMonitor.ts`) using `fs.watch`, debounce, 2-step `lstat` stability checks, bounded queue/concurrency, SHA-256 deduplication, and persistent configuration.
- Added `/monitoring` dashboard.

## Phase 2.2 — Local Analysis Agent
- Implemented isolated Electron `utilityProcess` local scanning agent (`desktop/src/agentWorker.ts`, `desktop/src/agentManager.ts`) over private `MessagePort` IPC authenticated with a per-session random token (`crypto.timingSafeEqual`).
- Reused existing backend pure-JS PE parsing and `heuristic-v1` inference modules directly without database, JWT, or `bcrypt` dependencies.
- Added `/scan` page with native file picker returning opaque selection IDs.

## Phase 2.1 — Electron Desktop Foundation & Experience
- Created Electron desktop shell (`desktop/src/main.ts`, `preload.ts`, `menu.ts`, `config.ts`, `agentContract.ts`) with `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, restrictive CSP, and narrow typed preload bridge.
- Enabled conditional Next.js static export (`DESKTOP_EXPORT=1`) and extracted shared analysis detail component to preserve both web and desktop routing.
- Aligned default dev origin (`http://localhost:3000`) with backend CORS configuration to fix Electron authentication requests.

## Phase 2.0 — Desktop Architecture Evaluation
- Evaluated Electron vs. Tauri and static export compatibility.
- Selected split architecture: hosted Express/PostgreSQL API for auth/history + local secret-free Electron `utilityProcess` for static PE analysis.

## Phase 1 — Web Application Stabilization & Security Hardening
- Hardened backend authentication, JWT config, rate limiting, CORS allowlist, per-user ownership/IDOR checks, upload magic-byte verification, and quarantine containment.
- Added bounds checks to `backend/src/utils/peParser.js` (`PARSER_VERSION = "1.1.0"`) and honest rule-based metadata to `backend/src/services/mlInference.service.js` (`heuristic-v1`, `isTrainedModel: false`).
- Applied Drizzle ORM schema migration (`0003_slippery_smiling_tiger.sql`) and upgraded frontend dependencies (`next@16.4.5`).
- Added automated backend unit and security test suites.

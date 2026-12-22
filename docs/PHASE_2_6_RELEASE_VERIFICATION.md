# Phase 2.6 — Release Verification Report

**Repository:** `D:\Sanki\FinalYear26`  
**Branch:** `phase-2/desktop-shell` (no commits, pushes, or merges performed)  
**Date:** 2026-12-22

---

## 1. Environment Details

- **OS:** Windows x64 (`10.0.26300`)
- **Node.js:** `v24.19.0`
- **npm:** `11.17.0`
- **Windows C# Compiler (`csc.exe`):** Present (`HAS_CSC=True`)
- **Local env files:** `backend/.env` (`True`, git-ignored), `frontend/.env.local` (`True`, git-ignored) — no secret values read or printed.

---

## 2. Automated Regression & Audit Results

| Area | Command | Result | Exit Code |
|---|---|---|---|
| **Backend tests** | `npm --prefix backend test` | **29/29 passed** (5 suites, 0 failed, 0 skipped) | `0` |
| **Backend prod audit** | `npm --prefix backend audit --omit=dev` | **0 vulnerabilities** | `0` |
| **Frontend TypeScript** | `npx --prefix frontend tsc --project frontend/tsconfig.json --noEmit` | Passed | `0` |
| **Frontend ESLint** | `npm --prefix frontend run lint` | Passed | `0` |
| **Frontend web build** | `npm --prefix frontend run build` | **13/13** routes compiled | `0` |
| **Frontend desktop export** | `npm --prefix frontend run build:desktop` | **13/13** routes exported (`frontend/out/`) | `0` |
| **Frontend audit** | `npm --prefix frontend audit` | **0 vulnerabilities** | `0` |
| **Desktop build + helper** | `npm --prefix desktop run build` | Passed (`pe-guardian-sigcheck.exe` compiled) | `0` |
| **Helper verify guard** | `node desktop/tools/build-sigcheck.js --verify-only` | Passed | `0` |
| **Desktop tests** | `npm --prefix desktop test` | **60 passed, 0 failed, 1 skipped** (8 suites) | `0` |
| **Detection evaluation** | `npm --prefix desktop run eval:detection` | `18/18` synthetic status, `7/7` synthetic class, `0/3` system PE FP | `0` |
| **Desktop prod audit** | `npm --prefix desktop audit --omit=dev` | **0 vulnerabilities** | `0` |

### Skipped Test Detail
- `desktop/tests/signature-inspector.test.js` → **`tests expired certificate signing fixture if OS allows`** (honestly skipped because `Set-AuthenticodeSignature` does not embed a signature with a pre-expired certificate).

### Honesty Note on Detection Evaluation
- `detection-eval.js` evaluates deterministic rule logic against **18 synthetic profiles** (`TP=8, FP=0, FN=0, TN=10`) and a read-only smoke check on `notepad.exe` (`risk=14`), `cmd.exe` (`risk=21`), and `calc.exe` (`risk=6`) (**0/3** false positives).
- **0 confirmed live malware samples are available** in this repository; real-world malware recall is **not** claimed.

---

## 3. Fresh Windows Installer Verification

- **Command:** `npm --prefix desktop run dist:win` → **exit `0`** (no `author` warning from `electron-builder` after Stage D metadata update).
- **Installer path:** `D:\Sanki\FinalYear26\desktop\release\PE Guardian Setup 0.1.0.exe`
- **Installer size:** `122,069,340` bytes (~116.4 MB)
- **Code signing:** Skipped (no release signing certificate configured — expected for dev builds).

### Unpacked Resource Checks (`desktop\release\win-unpacked\`)
| Check | Result |
|---|---|
| `PE Guardian.exe` | `True` |
| `resources\web\index.html` | `True` |
| `resources\analysis\utils\peParser.js` | `True` |
| `resources\analysis\services\peAnalyser.service.js` | `True` |
| `resources\analysis\services\mlInference.service.js` | `True` |
| `resources\bin\pe-guardian-sigcheck.exe` | `True` |
| `.env*` files bundled | **`0`** (`ENV_COUNT=0`) |
| Packaged helper executed against `node.exe` | **exit `0`** (`valid`, `trusted`, `OpenJS Foundation`, `timestampStatus: "present_valid"`, `revocationStatus: "unavailable"`) |

---

## 4. Security Verification Summary

- All production dependency audits report **0 vulnerabilities**.
- Zero `.env*` files or server secrets bundled in the Windows installer.
- Known dev-only transitive advisories remain unchanged from Stage C (`desktop`: 5 moderate, 5 high under `electron-builder`; `backend`: 2 moderate under `nodemon`).
- Local `backend/.env` (git-ignored) still holds a 20-char `JWT_SECRET` — manual pre-production rotation required by the user.

---

## 5. Manual Windows GUI Testing Checklist (Pending User Execution)

Interactive GUI validation was **not** performed in this headless session. Please verify manually on Windows:

1. Install `D:\Sanki\FinalYear26\desktop\release\PE Guardian Setup 0.1.0.exe`.
2. Launch PE Guardian without any dev servers running.
3. Confirm navigation across Dashboard, Upload, Analysis, Scan, Monitoring, and Quarantine (and Login when backend is running).
4. Scan `C:\Windows\System32\notepad.exe` and confirm **Not Embedded-Signed** + `unknown` / low risk score.
5. Scan an embedded-signed binary (e.g., `node.exe`) and verify **Digital Signature** card (**Valid & Trusted Signature**, publisher, timestamp, offline revocation note) and expandable **Certificate Details**.
6. Enable monitoring on a test folder, copy a harmless PE into it, and confirm detection appears with compact signature badge.
7. Test user-confirmed Quarantine → Restore → conflict handling.
8. Verify Windows toast notifications and in-app alerts fallback.
9. Close and reopen the app; confirm monitoring config and quarantine history persist.

---

## 6. Release-Readiness Verdict

**PASS for Stage F (GitHub Pre-Publication Review).** Zero automated test failures, zero production vulnerabilities, fresh installer built and verified cleanly. Outstanding items are non-blocking for GitHub source publication (manual GUI check, unsigned dev installer, expired-cert fixture, and local `backend/.env` secret rotation).

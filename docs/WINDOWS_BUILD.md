# Windows Build & Packaging Guide

PE Guardian packages as a standalone x64 Windows NSIS installer using `electron-builder`. The installed application does **not** require Node.js, Next.js dev servers, or development tools to run local scanning, monitoring, quarantine, or Authenticode checks.

---

## Prerequisites

- Windows 10/11 (x64)
- Node.js & npm (installed dependencies in `frontend/` and `desktop/`)
- .NET Framework 4.x C# compiler at `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`

---

## Build Steps

### 1. Export the Static Frontend for Desktop
```powershell
npm --prefix frontend run build:desktop
```
Outputs the static site to `frontend/out/` (git-ignored).

### 2. Compile & Package the Windows Installer
```powershell
npm --prefix desktop run dist:win
```
This runs:
1. `npm run build` — compiles `desktop/src/*.ts` to `desktop/dist/`, copies `splash.html`, and compiles `desktop/tools/pe-guardian-sigcheck.cs` into `desktop/dist/bin/pe-guardian-sigcheck.exe`.
2. `node tools/build-sigcheck.js --verify-only` — **aborts the Windows build** if the Authenticode helper is missing.
3. `electron-builder --win nsis` — builds `desktop/release/PE Guardian Setup 0.1.0.exe` and `desktop/release/win-unpacked/` (both git-ignored).

---

## Packaged Resources (`desktop/electron-builder.yml`)

| Source | Packaged Destination | Purpose |
|---|---|---|
| `frontend/out` | `resources/web/` | Static Next.js UI served on `127.0.0.1:0` |
| `desktop/dist/bin/pe-guardian-sigcheck.exe` | `resources/bin/pe-guardian-sigcheck.exe` | Read-only offline Authenticode inspector |
| `backend/src/utils/peParser.js` | `resources/analysis/utils/peParser.js` | Pure-JS PE32/PE32+ parser |
| `backend/src/services/peAnalyser.service.js` | `resources/analysis/services/peAnalyser.service.js` | Pure-JS hash & PE wrapper |
| `backend/src/services/mlInference.service.js` | `resources/analysis/services/mlInference.service.js` | Pure-JS `heuristic-v1` engine |

Zero `.env*` files, database URLs, JWT secrets, or `backend/node_modules/` packages are included.

---

## Post-Build Verification Checklist

1. Confirm `desktop/release/PE Guardian Setup 0.1.0.exe` exists.
2. Confirm `desktop/release/win-unpacked/resources/bin/pe-guardian-sigcheck.exe` exists and runs cleanly against a harmless signed binary (e.g., `node.exe`).
3. Confirm zero `.env*` files exist under `desktop/release/win-unpacked/`.
4. Test clean installation on a Windows machine without dev servers running.
5. Verify `/scan`, Digital Signature card, `/monitoring`, and `/quarantine` flows manually.

---

## Troubleshooting & Notes

- **Unsigned installer warning:** No code-signing certificate is configured for PE Guardian itself, so `electron-builder` skips signing `PE Guardian Setup 0.1.0.exe` and Windows SmartScreen may warn on launch.
- **Helper compilation failure:** Verify `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe` is present. Non-Windows builds skip helper compilation and report `verificationMethod: "unavailable"`.
- **Never commit generated binaries:** `desktop/release/`, `desktop/dist/`, and `*.exe` are excluded by `.gitignore`.

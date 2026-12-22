# Testing Guide

All commands below match actual scripts in `backend/package.json`, `frontend/package.json`, and `desktop/package.json`.

---

## Backend Tests & Audit

```powershell
# Unit, PE parser, heuristic inference, validation, and API security tests
npm --prefix backend test

# Production dependency vulnerability audit
npm --prefix backend audit --omit=dev
```

## Desktop Tests, Evaluation & Audit

```powershell
# Compile TypeScript + splash asset + Windows Authenticode helper
npm --prefix desktop run build

# Run all desktop test suites (folder monitor, local scanner, quarantine, static server,
# scan consistency, security config, Authenticode signature inspector, threat scoring)
npm --prefix desktop test

# Targeted suites
npm --prefix desktop run test:security
npm --prefix desktop run test:scanner

# Repeatable detection evaluation (synthetic profiles + read-only Windows system PE smoke check)
npm --prefix desktop run eval:detection

# Production dependency vulnerability audit
npm --prefix desktop audit --omit=dev
```

### Authenticode Signature Tests
`desktop/tests/signature-inspector.test.js` covers:
- Malformed JSON helper output, missing helper binary, and helper timeout handling.
- Unsigned synthetic PE64 (`not_signed`).
- Real embedded-signed Windows binary (`node.exe`) and a tampered copy in `os.tmpdir()` (`invalid_or_modified`).
- Ephemeral untrusted self-signed embedded-signed PE (`untrusted_chain`, without falsely claiming invalid digest).
- Pre-expired certificate fixture (honestly skipped if `Set-AuthenticodeSignature` rejects embedding a pre-expired cert).

On non-Windows hosts, native `WinVerifyTrust` tests are explicitly skipped.

## Frontend Checks, Builds & Audit

```powershell
# TypeScript typecheck
npx --prefix frontend tsc --project frontend/tsconfig.json --noEmit

# ESLint
npm --prefix frontend run lint

# Standard web production build
npm --prefix frontend run build

# Desktop static export build (writes frontend/out/)
npm --prefix frontend run build:desktop

# Dependency vulnerability audit
npm --prefix frontend audit
```

---

## Synthetic Evaluation vs. Real-World Malware Validation

- `desktop/tests/detection-eval.js` evaluates deterministic rule behavior against **synthetic labeled profiles** and a small read-only smoke check on harmless Windows system binaries (`notepad.exe`, `cmd.exe`, `calc.exe`).
- **Zero live malware samples are included in this repository.** Passing synthetic profile tests verifies rule consistency and false-positive guards — it does **not** measure real-world malware recall or ML generalization.
- Interactive Electron GUI checks (Scan page layout, Digital Signature card, Certificate Details expansion, Monitoring badges, Quarantine dialogs, Windows toast delivery) must be performed manually on Windows.

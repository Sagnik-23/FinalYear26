# Security Policy & Architecture

## Safety Disclaimers

- **Never execute suspicious samples on the host system.** PE Guardian is strictly a read-only static analysis tool.
- **No dynamic malware sandbox yet.** Isolated VM-based dynamic behavior analysis is planned for a future phase and is **not** implemented in the current release.
- **Valid digital signatures do not guarantee safety**, and unsigned executables are not automatically malicious.
- **Heuristic risk scores (0–100) are not probabilities.** They reflect weighted, deduplicated static evidence from deterministic rules.

---

## Electron Desktop Security Architecture

| Control | Implementation |
|---|---|
| Renderer Isolation | `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true` |
| Preload Bridge | Narrow, typed `contextBridge` API (`desktop/src/preload.ts`) with zero arbitrary IPC, filesystem, or shell exposure |
| IPC Validation | Strict sender-origin validation and explicit argument checking in `desktop/src/main.ts` |
| Content Security Policy | Restrictive CSP without `object-src` or wildcard `frame-ancestors` |
| External Links | Validated and opened safely outside Electron renderer |
| Packaged Web Server | Loopback-only (`127.0.0.1:0`) static file server with path-traversal protection (`desktop/src/staticServer.ts`) |

---

## Local Analysis Agent Isolation

- Runs inside an isolated Electron `utilityProcess` (`desktop/src/agentWorker.ts`), communicating over Chromium `MessagePort` IPC — **no localhost TCP port is opened**.
- Every request is authenticated with a fresh 32-byte per-session token verified with `crypto.timingSafeEqual`.
- Contains **zero** database credentials, **zero** JWT secrets, and **zero** Express/`bcrypt` imports.
- Opens inspected files strictly read-only and never loads, spawns, or executes target binaries.

---

## File Handling, Symlinks & Quarantine Safeguards

- **Extension & size checks:** Restricts local scans to `.exe`, `.dll`, and `.sys` within size limits (`20 MB` default).
- **Symlink & junction protection:** Uses `lstat` and `realpath` containment checks; rejects symlinks, directories, and paths escaping monitored roots.
- **Mid-scan modification checks:** Re-checks file metadata after reading and after signature inspection, emitting warnings if changed.
- **User-controlled quarantine only:** Never quarantines or deletes files automatically. Moves require explicit user confirmation, verify SHA-256 before and after copy/restore, protect existing destination files from silent overwrite, and recover interrupted `restoring` states on startup.
- **Backend uploads:** Validate MZ magic bytes, sanitize filenames, enforce per-user ownership/IDOR checks, and store samples outside publicly served paths.

---

## Authenticode Verification Limitations

- Uses read-only Windows `WinVerifyTrust` + `CryptQueryObject` helper (`desktop/tools/pe-guardian-sigcheck.cs`) invoked via `execFile` with `shell: false`, `windowsHide: true`, and a `5000 ms` timeout.
- **Offline-only:** Configured with `WTD_CACHE_ONLY_URL_RETRIEVAL` so it never initiates outbound CRL/OCSP requests or uploads file hashes. Uncached chains honestly report `revocationStatus: "unavailable"`.
- **Embedded signatures only:** Catalog-signed (`.cat`) Windows system binaries report `not_signed`.
- **No risk-score dilution:** Trusted signatures contribute `0` risk-score reduction and never override corroborated suspicious indicators.

---

## Static Analysis Limitations

- Both `evidence-v2` and `heuristic-v1` are **deterministic heuristic engines**, not trained machine learning models.
- PE parsing does not yet inspect exports, TLS callbacks, overlay entropy, Rich headers, strings/IOCs, or imphash.
- No live malware dataset is bundled; real-world malware detection recall has not been established.

---

## Secret Management

- Never commit `.env`, `.env.local`, private keys (`*.key`, `*.pem`), signing certificates (`*.pfx`, `*.p12`), or generated installers.
- Use `backend/.env.example` and `frontend/.env.example` as templates.
- Keep `JWT_SECRET` at least 32 cryptographically random characters in production environments.
- Packaged Windows installers exclude all `.env*` files, database URLs, and server secrets.

---

## Reporting a Vulnerability

If you discover a security issue in PE Guardian:
1. Do **not** open a public issue containing exploit details, real malware samples, or credentials.
2. Report the issue privately to the repository maintainer via GitHub security advisories or direct contact with a minimal, harmless reproduction description.
3. Never attach live malware binaries or secret values.

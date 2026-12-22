# PE Guardian Roadmap

This document clearly separates **currently implemented** functionality from **planned future work**.

---

## Implemented (Through Phase 2.5.1)

- **Web Platform & Hardened API (Phase 1):** Next.js frontend, Express 5 + Drizzle ORM + PostgreSQL (Neon) backend, JWT authentication, rate limiting, CORS allowlist, per-user ownership/IDOR checks, upload magic-byte verification, and automated backend tests.
- **Electron Desktop Shell (Phase 2.1):** Hardened `BrowserWindow` (`contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`), restrictive CSP, narrow typed preload API, native menus, and conditional Next.js static export.
- **Local Static PE Analysis Agent (Phase 2.2):** Isolated `utilityProcess` over private `MessagePort` IPC, reusing pure-JS PE32/PE32+ parsing and `heuristic-v1` inference with zero database or JWT secrets on the client.
- **Threat Assessment & Folder Monitoring (Phase 2.3):** `evidence-v2` scoring with separated verdict/category/score/confidence fields, correlated-group deduplication, RMM/dual-use distinction, and user-selected real-time folder monitoring with stability checks and bounded queues.
- **Quarantine & Standalone Packaging (Phase 2.4 / 2.4.1):** Explicit user-controlled reversible quarantine with SHA-256 verification and crash recovery, Windows toast notifications with in-app fallback alerts, loopback static frontend server, and NSIS x64 installer.
- **Detection Accuracy & Explainability Refinements (Phase 2.5):** Qualitative heuristic confidence, classification rationale, contradictory-signal reporting, repeatable synthetic evaluation suite, and manual-vs-automatic scan consistency tests.
- **Authenticode Signature Intelligence (Phase 2.5.1):** Read-only offline Windows `WinVerifyTrust` + `CryptQueryObject` helper integrated strictly as contextual evidence, with Digital Signature UI on `/scan` and compact badges on `/monitoring`.

---

## Planned (Not Yet Implemented)

### Phase 3 — Isolated Dynamic Analysis Sandbox
- Dedicated isolated Windows VM-based malware sandbox (separate from the host desktop process).
- Controlled, authenticated sample transfer from desktop app to sandbox manager service.
- Dynamic behavior monitoring collecting process, registry, filesystem, and network activity.
- Unified dynamic + static analysis reporting without ever executing suspicious files on the host.

### Additional Future Enhancements
- Trained ML classification service (e.g., EMBER / BODMAS) with genuine `shap.TreeExplainer` attributions and documented validation datasets.
- Extended static PE parsing: catalog (`.cat`) signatures, exports, TLS callbacks, overlay entropy, Rich headers, strings/IOCs, and imphash.
- Code signing for the PE Guardian Windows installer and automated update delivery.
- Repository CI/CD quality gates and release automation.

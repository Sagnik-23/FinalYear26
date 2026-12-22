/**
 * Phase 2.1.1 — Local Analysis Agent Integration Contract (Design & Interface Only)
 *
 * IMPORTANT:
 * - No PE parsing duplication is implemented here.
 * - No unauthenticated localhost HTTP service is started in Phase 2.1.1.
 * - No dynamic malware execution or VM orchestration exists in this phase.
 *
 * Transport Recommendation (Electron `utilityProcess` vs. independent `node.exe`):
 * - Electron `utilityProcess.fork()` is the preferred default for Phase 2.1.2+
 *   because:
 *   1. It communicates over private Chromium `MessagePort` IPC (NO open localhost TCP
 *      port to protect against SSRF or other local processes probing it!).
 *   2. It reuses Electron's built-in Node runtime (no separate `node.exe` download).
 *   3. Because `bcrypt` and `@neondatabase/serverless` stay exclusively on the
 *      hosted remote API, the Local Analysis Agent is 100% pure JS with zero
 *      native C++ addon ABI mismatch issues.
 * - If a future phase needs CPU/RAM hard isolation or an independent OS daemon
 *   shared with a VM Sandbox Manager, fall back to a dedicated child process
 *   speaking over a Windows Named Pipe (ACL-restricted to the current SID) or
 *   per-launch random-token-authenticated 127.0.0.1 HTTP.
 */

export type AgentLifecycleState = "idle" | "starting" | "ready" | "error" | "stopped";

export interface AgentStatusSnapshot {
  state: AgentLifecycleState;
  message: string;
  transport: "not-started" | "utility-process" | "node-child";
}

export interface LocalAnalysisRequest {
  requestId: string;
  /** Controlled path selected strictly through Electron's main-process dialog */
  samplePath: string;
  /** Maximum permitted sample size enforced before reading */
  maxSizeBytes: number;
  /** Abort deadline in milliseconds */
  timeoutMs: number;
}

export interface LocalAnalysisResult {
  requestId: string;
  status: "completed" | "rejected" | "failed" | "timed_out";
  hashes?: {
    md5: string;
    sha1: string;
    sha256: string;
  };
  /** Sanitized static PE metadata matching the existing backend report contract */
  report?: Record<string, unknown>;
  /** Guarantees whether any temporary quarantine copy was purged */
  tempFileCleaned: boolean;
  errorCode?: string;
  errorMessage?: string;
}

export interface LocalAnalysisAgentManager {
  start(): Promise<void>;
  getStatus(): AgentStatusSnapshot;
  analyzeFile(request: LocalAnalysisRequest): Promise<LocalAnalysisResult>;
  stop(): Promise<void>;
}

/**
 * Placeholder lifecycle stub for Phase 2.1.1.
 * Explicitly remains idle until Phase 2.1.2 wires the real Local Analysis Agent.
 */
export class StubLocalAnalysisAgentManager implements LocalAnalysisAgentManager {
  async start(): Promise<void> {
    // Intentionally a no-op in Phase 2.1.1
  }

  getStatus(): AgentStatusSnapshot {
    return {
      state: "idle",
      message: "Local Analysis Agent contract initialized (not started in Phase 2.1.1).",
      transport: "not-started",
    };
  }

  async analyzeFile(request: LocalAnalysisRequest): Promise<LocalAnalysisResult> {
    return {
      requestId: request.requestId,
      status: "rejected",
      tempFileCleaned: true,
      errorCode: "AGENT_NOT_ENABLED",
      errorMessage: "Local Analysis Agent execution will be enabled in Phase 2.1.2.",
    };
  }

  async stop(): Promise<void> {
    // Intentionally a no-op in Phase 2.1.1
  }
}

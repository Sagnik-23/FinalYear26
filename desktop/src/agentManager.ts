import crypto from "crypto";
import path from "path";
import { app, utilityProcess, UtilityProcess } from "electron";
import { AgentLifecycleState, AgentStatusSnapshot } from "./agentContract";
import { LocalScanReport } from "./agentWorker";

interface PendingRequest {
  resolve: (value: LocalScanReport) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

const SCAN_TIMEOUT_MS = 30_000;
const MAX_AUTO_RESTARTS = 2;

/**
 * Manages the isolated Electron utilityProcess running the Local Static PE Analysis Agent.
 * - Uses private Chromium MessagePort IPC (no open localhost TCP port).
 * - Authenticates every request with a fresh per-session random token.
 * - Contains zero database credentials and zero server JWT secrets.
 * - Handles unexpected crashes and cleanly rejects pending requests.
 */
export class UtilityProcessAgentManager {
  private child: UtilityProcess | null = null;
  private sessionToken = "";
  private state: AgentLifecycleState = "idle";
  private message = "Local Analysis Agent not started.";
  private restartCount = 0;
  private isStopping = false;
  private pending = new Map<string, PendingRequest>();

  async start(): Promise<void> {
    if (this.child && this.state === "ready") {
      return;
    }

    this.isStopping = false;
    this.state = "starting";
    this.message = "Starting isolated Local Analysis Agent...";
    this.sessionToken = crypto.randomBytes(32).toString("hex");

    const workerPath = path.join(__dirname, "agentWorker.js");
    const backendSrcDir = app.isPackaged
      ? path.join(process.resourcesPath, "analysis")
      : path.resolve(__dirname, "../../backend/src");

    try {
      const child = utilityProcess.fork(workerPath, [], {
        serviceName: "PE Guardian Local Static Analysis Agent",
        env: {
          PE_GUARDIAN_AGENT_TOKEN: this.sessionToken,
          PE_GUARDIAN_BACKEND_SRC: backendSrcDir,
          NODE_ENV: process.env.NODE_ENV || "development",
        },
        stdio: "pipe",
      });

      this.child = child;

      child.on("message", (rawMessage: unknown) => {
        if (this.child !== child) return;
        this.handleWorkerMessage(rawMessage);
      });

      child.on("exit", (code) => {
        if (this.child !== child) return;
        const wasExpected = this.isStopping;
        this.child = null;
        this.rejectAllPending(
          new Error(
            wasExpected
              ? "Local Analysis Agent stopped."
              : `Local Analysis Agent exited unexpectedly (code ${code}).`
          )
        );

        if (wasExpected) {
          this.state = "stopped";
          this.message = "Local Analysis Agent stopped cleanly.";
        } else {
          this.state = "error";
          this.message = `Local Analysis Agent terminated unexpectedly (exit code ${code}).`;
        }
      });

      child.on("spawn", () => {
        if (this.child !== child || this.isStopping) return;
        this.state = "ready";
        this.message = "Local Analysis Agent running (static PE analysis, isolated IPC).";
        this.restartCount = 0;
      });
    } catch (err) {
      this.state = "error";
      this.message = err instanceof Error ? err.message : "Failed to start Local Analysis Agent.";
      this.child = null;
    }
  }

  getStatus(): AgentStatusSnapshot {
    return {
      state: this.state,
      message: this.message,
      transport: this.child ? "utility-process" : "not-started",
    };
  }

  async scanFile(samplePath: string, originalFilename: string): Promise<LocalScanReport> {
    if (!this.child || this.state !== "ready") {
      if (this.restartCount < MAX_AUTO_RESTARTS && !this.isStopping) {
        this.restartCount += 1;
        await this.start();
      }
    }

    if (!this.child || this.state !== "ready") {
      throw new Error("Local Analysis Agent is not available. Try restarting the agent.");
    }

    const requestId = crypto.randomUUID();
    const scanId = `local-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;

    return new Promise<LocalScanReport>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(requestId);
        reject(new Error("Local scan timed out after 30 seconds."));
      }, SCAN_TIMEOUT_MS);

      this.pending.set(requestId, { resolve, reject, timer });

      try {
        this.child!.postMessage({
          type: "scan",
          authToken: this.sessionToken,
          requestId,
          scanId,
          samplePath,
          originalFilename,
        });
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(requestId);
        reject(err instanceof Error ? err : new Error("Failed to send scan request to agent."));
      }
    });
  }

  async restart(): Promise<AgentStatusSnapshot> {
    await this.stop();
    this.restartCount = 0;
    await this.start();
    return this.getStatus();
  }

  async stop(): Promise<void> {
    this.isStopping = true;
    this.rejectAllPending(new Error("Local Analysis Agent shutting down."));
    if (this.child) {
      try {
        this.child.kill();
      } catch {
        // Already exited
      }
      this.child = null;
    }
    this.state = "stopped";
    this.message = "Local Analysis Agent stopped.";
  }

  private handleWorkerMessage(rawMessage: unknown): void {
    if (!rawMessage || typeof rawMessage !== "object") return;
    const msg = rawMessage as {
      requestId?: string;
      type?: string;
      report?: LocalScanReport;
      errorMessage?: string;
    };
    if (!msg.requestId) return;

    const entry = this.pending.get(msg.requestId);
    if (!entry) return;

    clearTimeout(entry.timer);
    this.pending.delete(msg.requestId);

    if (msg.type === "scan-result" && msg.report) {
      entry.resolve(msg.report);
    } else {
      entry.reject(new Error(msg.errorMessage || "Local Analysis Agent returned an error."));
    }
  }

  private rejectAllPending(error: Error): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(error);
      this.pending.delete(id);
    }
  }
}

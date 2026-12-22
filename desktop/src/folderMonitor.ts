import crypto from "crypto";
import fs from "fs";
import path from "path";
import { LocalScanReport } from "./agentWorker";

export interface MonitoredFolder {
  id: string;
  path: string;
  enabled: boolean;
  addedAt: string;
  available: boolean;
  lastError?: string;
}

export interface MonitoringConfig {
  monitoringEnabled: boolean;
  paused: boolean;
  notificationsEnabled: boolean;
  folders: MonitoredFolder[];
}

export interface DetectionHistoryEntry {
  id: string;
  source: "automatic" | "manual";
  filePath: string;
  scannedAt: string;
  report: LocalScanReport;
}

export interface InAppAlert {
  id: string;
  kind: "detection" | "warning" | "error";
  title: string;
  body: string;
  createdAt: string;
  nativeDelivered: boolean;
  deliveryError?: string;
}

export interface MonitoringStateSnapshot {
  enabled: boolean;
  paused: boolean;
  running: boolean;
  notificationsEnabled: boolean;
  notificationsSupported: boolean;
  folders: MonitoredFolder[];
  queueLength: number;
  activeScans: number;
  completedScans: number;
  suspiciousCount: number;
  history: DetectionHistoryEntry[];
  warnings: string[];
  alerts: InAppAlert[];
}

export interface NotificationDispatchResult {
  delivered: boolean;
  error?: string;
}

export interface FolderMonitorOptions {
  configPath: string;
  scanFile: (filePath: string, originalFilename: string) => Promise<LocalScanReport>;
  isNotificationsSupported?: () => boolean;
  onNotify?: (
    title: string,
    body: string,
    kind: "detection" | "warning" | "error"
  ) => NotificationDispatchResult | void;
  debounceMs?: number;
  stabilityCheckMs?: number;
  maxConcurrency?: number;
  maxQueueSize?: number;
  maxHistory?: number;
}

const SUPPORTED_EXT = new Set([".exe", ".dll", ".sys"]);

function normalizePathForCompare(p: string): string {
  const resolved = path.resolve(p).replace(/[\\/]+$/, "");
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

export function isSystemDirectory(targetPath: string): boolean {
  if (process.platform !== "win32") return false;
  const norm = normalizePathForCompare(targetPath);
  const winDir = (process.env.WINDIR || process.env.SystemRoot || "C:\\Windows").toLowerCase();
  return norm === winDir || norm.startsWith(winDir + "\\");
}

export function isOverlappingPath(candidatePath: string, existingPath: string): boolean {
  const a = normalizePathForCompare(candidatePath);
  const b = normalizePathForCompare(existingPath);
  if (a === b) return true;
  const sep = process.platform === "win32" ? "\\" : "/";
  return a.startsWith(b + sep) || b.startsWith(a + sep);
}

/**
 * Real-Time User-Selected Folder Monitoring & Controlled Static Scan Queue
 * (Phase 2.4.1: notification support reporting, dedup, error logging & in-app alert fallback)
 */
export class FolderMonitorService {
  private config: MonitoringConfig;
  private watchers = new Map<string, fs.FSWatcher>();
  private debounceTimers = new Map<string, NodeJS.Timeout>();
  private stabilityTimers = new Map<string, NodeJS.Timeout>();
  private queue: Array<{ filePath: string; folderRoot: string; retriesLeft: number }> = [];
  private queuedSet = new Set<string>();
  private activePaths = new Set<string>();
  private contentCache = new Map<string, { sha256: string; size: number; mtimeMs: number }>();
  private recentNotificationKeys = new Map<string, number>();
  private history: DetectionHistoryEntry[] = [];
  private warnings: string[] = [];
  private alerts: InAppAlert[] = [];
  private completedScans = 0;
  private suspiciousCount = 0;
  private isRunning = false;

  private readonly configPath: string;
  private readonly scanFile: FolderMonitorOptions["scanFile"];
  private readonly isNotificationsSupported: () => boolean;
  private readonly onNotify?: FolderMonitorOptions["onNotify"];
  private readonly debounceMs: number;
  private readonly stabilityCheckMs: number;
  private readonly maxConcurrency: number;
  private readonly maxQueueSize: number;
  private readonly maxHistory: number;

  constructor(options: FolderMonitorOptions) {
    this.configPath = options.configPath;
    this.scanFile = options.scanFile;
    this.isNotificationsSupported = options.isNotificationsSupported ?? (() => Boolean(options.onNotify));
    this.onNotify = options.onNotify;
    this.debounceMs = options.debounceMs ?? 600;
    this.stabilityCheckMs = options.stabilityCheckMs ?? 400;
    this.maxConcurrency = options.maxConcurrency ?? 2;
    this.maxQueueSize = options.maxQueueSize ?? 200;
    this.maxHistory = options.maxHistory ?? 100;
    this.config = this.loadConfig();
  }

  private loadConfig(): MonitoringConfig {
    try {
      if (fs.existsSync(this.configPath)) {
        const parsed = JSON.parse(
          fs.readFileSync(this.configPath, "utf8")
        ) as Partial<MonitoringConfig>;
        return {
          monitoringEnabled: Boolean(parsed.monitoringEnabled),
          paused: Boolean(parsed.paused),
          notificationsEnabled: parsed.notificationsEnabled !== false,
          folders: Array.isArray(parsed.folders)
            ? parsed.folders.filter(
                (f) => f && typeof f.path === "string" && typeof f.id === "string"
              )
            : [],
        };
      }
    } catch {
      this.warnings.push("Failed to parse saved monitoring config; initialized defaults.");
    }
    return {
      monitoringEnabled: false,
      paused: false,
      notificationsEnabled: true,
      folders: [],
    };
  }

  private saveConfig(): void {
    try {
      fs.mkdirSync(path.dirname(this.configPath), { recursive: true });
      const tmpPath = `${this.configPath}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(this.config, null, 2), "utf8");
      fs.renameSync(tmpPath, this.configPath);
    } catch (err) {
      this.warnings.push(
        `Unable to persist monitoring config: ${err instanceof Error ? err.message : "unknown error"}`
      );
    }
  }

  recordExternalNotificationError(message: string): void {
    this.warnings.push(`Notification error: ${message}`);
    const latest = this.alerts[0];
    if (latest) {
      latest.nativeDelivered = false;
      latest.deliveryError = message;
    }
  }

  private notify(
    title: string,
    body: string,
    kind: "detection" | "warning" | "error",
    dedupKey?: string
  ): void {
    const now = Date.now();
    if (dedupKey) {
      const last = this.recentNotificationKeys.get(dedupKey);
      if (last && now - last < 60_000) {
        return;
      }
      this.recentNotificationKeys.set(dedupKey, now);
    }

    let nativeDelivered = false;
    let deliveryError: string | undefined;

    if (this.config.notificationsEnabled && this.onNotify) {
      if (!this.isNotificationsSupported()) {
        deliveryError = "Native desktop notifications are not supported on this environment.";
      } else {
        try {
          const result = this.onNotify(title, body, kind);
          if (result && typeof result === "object") {
            nativeDelivered = result.delivered;
            deliveryError = result.error;
          } else {
            nativeDelivered = true;
          }
        } catch (err) {
          nativeDelivered = false;
          deliveryError = err instanceof Error ? err.message : "Failed to dispatch notification.";
          this.warnings.push(`Notification failed: ${deliveryError}`);
        }
      }
    }

    // Always record meaningful events as in-app fallback alerts
    this.alerts.unshift({
      id: crypto.randomUUID(),
      kind,
      title,
      body,
      createdAt: new Date().toISOString(),
      nativeDelivered,
      deliveryError,
    });
    if (this.alerts.length > 50) {
      this.alerts.length = 50;
    }
  }

  async addFolder(
    folderPath: string
  ): Promise<{ ok: boolean; error?: string; folder?: MonitoredFolder }> {
    if (typeof folderPath !== "string" || folderPath.trim().length === 0 || folderPath.includes("\0")) {
      return { ok: false, error: "Invalid folder path." };
    }

    const resolved = path.resolve(folderPath.trim());
    if (isSystemDirectory(resolved)) {
      return {
        ok: false,
        error: "Windows system directories are blocked from monitoring by default.",
      };
    }

    let stats: fs.Stats;
    try {
      stats = await fs.promises.lstat(resolved);
    } catch {
      return { ok: false, error: "Folder does not exist or cannot be accessed." };
    }

    if (stats.isSymbolicLink() || !stats.isDirectory()) {
      return {
        ok: false,
        error: "Selected path must be a regular directory (not a symlink or file).",
      };
    }

    for (const existing of this.config.folders) {
      if (isOverlappingPath(resolved, existing.path)) {
        return {
          ok: false,
          error: `Folder overlaps with already monitored path: "${existing.path}".`,
        };
      }
    }

    const folder: MonitoredFolder = {
      id: crypto.randomUUID(),
      path: resolved,
      enabled: true,
      addedAt: new Date().toISOString(),
      available: true,
    };

    this.config.folders.push(folder);
    this.saveConfig();

    if (this.config.monitoringEnabled && !this.config.paused) {
      this.attachWatcher(folder);
    }

    return { ok: true, folder };
  }

  removeFolder(folderId: string): boolean {
    const idx = this.config.folders.findIndex((f) => f.id === folderId);
    if (idx === -1) return false;
    this.detachWatcher(folderId);
    this.config.folders.splice(idx, 1);
    this.saveConfig();
    return true;
  }

  setFolderEnabled(folderId: string, enabled: boolean): boolean {
    const folder = this.config.folders.find((f) => f.id === folderId);
    if (!folder) return false;
    folder.enabled = enabled;
    this.saveConfig();
    if (enabled && this.config.monitoringEnabled && !this.config.paused) {
      this.attachWatcher(folder);
    } else {
      this.detachWatcher(folderId);
    }
    return true;
  }

  setNotificationsEnabled(enabled: boolean): void {
    this.config.notificationsEnabled = enabled;
    this.saveConfig();
  }

  start(): void {
    this.config.monitoringEnabled = true;
    this.config.paused = false;
    this.isRunning = true;
    this.saveConfig();
    this.syncWatchers();
  }

  pause(): void {
    this.config.paused = true;
    this.isRunning = false;
    this.saveConfig();
    this.detachAllWatchers();
  }

  resume(): void {
    if (!this.config.monitoringEnabled) {
      this.start();
      return;
    }
    this.config.paused = false;
    this.isRunning = true;
    this.saveConfig();
    this.syncWatchers();
  }

  stop(): void {
    this.config.monitoringEnabled = false;
    this.isRunning = false;
    this.saveConfig();
    this.detachAllWatchers();
    this.clearTimers();
  }

  recover(): void {
    if (this.config.monitoringEnabled && !this.config.paused) {
      this.isRunning = true;
      this.syncWatchers();
      void this.drainQueue();
    }
  }

  recordManualScan(filePath: string, report: LocalScanReport): void {
    this.recordHistory("manual", filePath, report);
  }

  clearHistory(): void {
    this.history = [];
    this.warnings = [];
    this.alerts = [];
  }

  getState(): MonitoringStateSnapshot {
    this.refreshAvailability();
    return {
      enabled: this.config.monitoringEnabled,
      paused: this.config.paused,
      running: this.isRunning && !this.config.paused && this.watchers.size > 0,
      notificationsEnabled: this.config.notificationsEnabled,
      notificationsSupported: this.isNotificationsSupported(),
      folders: this.config.folders.map((f) => ({ ...f })),
      queueLength: this.queue.length,
      activeScans: this.activePaths.size,
      completedScans: this.completedScans,
      suspiciousCount: this.suspiciousCount,
      history: this.history.slice(0, this.maxHistory),
      warnings: this.warnings.slice(-20),
      alerts: this.alerts.slice(0, 20),
    };
  }

  private refreshAvailability(): void {
    for (const folder of this.config.folders) {
      const exists = fs.existsSync(folder.path);
      if (folder.available && !exists) {
        folder.available = false;
        folder.lastError = "Folder or external drive is disconnected or inaccessible.";
        this.detachWatcher(folder.id);
        this.notify(
          "PE Guardian — Drive Disconnected",
          `Monitored folder is no longer accessible: ${path.basename(folder.path)}`,
          "warning",
          `drive:${folder.id}`
        );
      } else if (!folder.available && exists) {
        folder.available = true;
        folder.lastError = undefined;
        if (folder.enabled && this.config.monitoringEnabled && !this.config.paused) {
          this.attachWatcher(folder);
        }
      }
    }
  }

  private syncWatchers(): void {
    for (const folder of this.config.folders) {
      if (folder.enabled && this.config.monitoringEnabled && !this.config.paused) {
        this.attachWatcher(folder);
      } else {
        this.detachWatcher(folder.id);
      }
    }
  }

  private attachWatcher(folder: MonitoredFolder): void {
    if (this.watchers.has(folder.id)) return;
    if (!fs.existsSync(folder.path)) {
      folder.available = false;
      folder.lastError = "Folder is currently unavailable.";
      return;
    }

    try {
      const watcher = fs.watch(
        folder.path,
        { recursive: process.platform === "win32" },
        (_eventType, rawFilename) => {
          if (!rawFilename || typeof rawFilename !== "string") return;
          if (this.config.paused || !this.config.monitoringEnabled) return;
          const candidatePath = path.resolve(folder.path, rawFilename);
          this.handleFsEvent(candidatePath, folder.path);
        }
      );

      watcher.on("error", (err) => {
        folder.available = false;
        folder.lastError = err.message;
        this.detachWatcher(folder.id);
        this.warnings.push(`Watcher stopped for "${folder.path}": ${err.message}`);
        this.notify(
          "PE Guardian — Monitoring Stopped",
          `Watcher error on ${path.basename(folder.path)}: ${err.message}`,
          "error",
          `watcher:${folder.id}`
        );
      });

      this.watchers.set(folder.id, watcher);
      folder.available = true;
      folder.lastError = undefined;
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Unable to start watcher.";
      folder.available = false;
      folder.lastError = msg;
      this.warnings.push(`Failed to watch "${folder.path}": ${msg}`);
      this.notify(
        "PE Guardian — Watcher Error",
        `Could not watch ${path.basename(folder.path)}: ${msg}`,
        "error",
        `watcher:${folder.id}`
      );
    }
  }

  private detachWatcher(folderId: string): void {
    const existing = this.watchers.get(folderId);
    if (existing) {
      try {
        existing.close();
      } catch {
        // Ignore close errors
      }
      this.watchers.delete(folderId);
    }
  }

  private detachAllWatchers(): void {
    for (const id of Array.from(this.watchers.keys())) {
      this.detachWatcher(id);
    }
  }

  private clearTimers(): void {
    for (const t of this.debounceTimers.values()) clearTimeout(t);
    for (const t of this.stabilityTimers.values()) clearTimeout(t);
    this.debounceTimers.clear();
    this.stabilityTimers.clear();
  }

  private isInsideRoot(targetPath: string, rootPath: string): boolean {
    const normTarget = normalizePathForCompare(targetPath);
    const normRoot = normalizePathForCompare(rootPath);
    const sep = process.platform === "win32" ? "\\" : "/";
    return normTarget === normRoot || normTarget.startsWith(normRoot + sep);
  }

  private handleFsEvent(filePath: string, folderRoot: string): void {
    if (!this.isInsideRoot(filePath, folderRoot)) return;
    const ext = path.extname(filePath).toLowerCase();
    if (!SUPPORTED_EXT.has(ext)) return;

    const key = normalizePathForCompare(filePath);
    const prevTimer = this.debounceTimers.get(key);
    if (prevTimer) clearTimeout(prevTimer);

    const timer = setTimeout(() => {
      this.debounceTimers.delete(key);
      void this.verifyStabilityAndEnqueue(filePath, folderRoot);
    }, this.debounceMs);
    if (typeof timer.unref === "function") timer.unref();
    this.debounceTimers.set(key, timer);
  }

  private async verifyStabilityAndEnqueue(filePath: string, folderRoot: string): Promise<void> {
    const key = normalizePathForCompare(filePath);
    let stat1: fs.Stats;
    try {
      stat1 = await fs.promises.lstat(filePath);
    } catch {
      this.contentCache.delete(key);
      return;
    }

    if (stat1.isSymbolicLink() || !stat1.isFile() || stat1.size === 0) {
      return;
    }

    try {
      const [realTarget, realRoot] = await Promise.all([
        fs.promises.realpath(filePath),
        fs.promises.realpath(folderRoot),
      ]);
      if (!this.isInsideRoot(realTarget, realRoot)) {
        this.warnings.push(`Skipped path escaping monitored folder: "${filePath}"`);
        return;
      }
    } catch {
      return;
    }

    const cached = this.contentCache.get(key);
    if (cached && cached.size === stat1.size && cached.mtimeMs === stat1.mtimeMs) {
      return;
    }

    const prevStab = this.stabilityTimers.get(key);
    if (prevStab) clearTimeout(prevStab);

    const timer = setTimeout(async () => {
      this.stabilityTimers.delete(key);
      let stat2: fs.Stats;
      try {
        stat2 = await fs.promises.lstat(filePath);
      } catch {
        return;
      }
      if (stat2.size !== stat1.size || stat2.mtimeMs !== stat1.mtimeMs) {
        this.handleFsEvent(filePath, folderRoot);
        return;
      }
      this.enqueueScan(filePath, folderRoot, 1);
    }, this.stabilityCheckMs);
    if (typeof timer.unref === "function") timer.unref();
    this.stabilityTimers.set(key, timer);
  }

  enqueueScan(filePath: string, folderRoot: string, retriesLeft: number): void {
    const key = normalizePathForCompare(filePath);
    if (this.queuedSet.has(key) || this.activePaths.has(key)) return;
    if (this.queue.length >= this.maxQueueSize) {
      this.warnings.push(`Scan queue limit (${this.maxQueueSize}) reached; dropped "${filePath}".`);
      this.notify(
        "PE Guardian — Queue Full",
        `Scan queue exceeded ${this.maxQueueSize} pending files.`,
        "error",
        "queue_full"
      );
      return;
    }
    this.queuedSet.add(key);
    this.queue.push({ filePath, folderRoot, retriesLeft });
    void this.drainQueue();
  }

  private async drainQueue(): Promise<void> {
    while (this.activePaths.size < this.maxConcurrency && this.queue.length > 0) {
      const item = this.queue.shift()!;
      const key = normalizePathForCompare(item.filePath);
      this.queuedSet.delete(key);
      this.activePaths.add(key);

      void this.executeQueuedScan(item, key).finally(() => {
        this.activePaths.delete(key);
        void this.drainQueue();
      });
    }
  }

  private async executeQueuedScan(
    item: { filePath: string; folderRoot: string; retriesLeft: number },
    key: string
  ): Promise<void> {
    try {
      const stat = await fs.promises.lstat(item.filePath);
      if (stat.isSymbolicLink() || !stat.isFile()) return;

      const report = await this.scanFile(item.filePath, path.basename(item.filePath));
      const sha256 = report.hashes?.sha256;

      if (
        report.warnings.some((w) => /changed while reading/i.test(w)) &&
        item.retriesLeft > 0
      ) {
        this.enqueueScan(item.filePath, item.folderRoot, item.retriesLeft - 1);
        return;
      }

      const prev = this.contentCache.get(key);
      if (sha256 && prev && prev.sha256 === sha256) {
        return;
      }

      if (sha256) {
        this.contentCache.set(key, { sha256, size: stat.size, mtimeMs: stat.mtimeMs });
      }

      this.recordHistory("automatic", item.filePath, report);

      const statusV2 = report.threatAssessmentV2?.detectionStatus;
      if (statusV2 === "known_malware_detected") {
        this.notify(
          "PE Guardian — Known Malware Detected",
          `${report.file.filename} matched a known malware indicator (Risk ${
            report.threatAssessmentV2?.riskScore ?? 95
          }/100).`,
          "detection",
          `detect:${key}:${sha256 || "nohash"}`
        );
      } else if (statusV2 === "suspicious" || report.assessment === "suspicious_detected") {
        this.notify(
          "PE Guardian — Suspicious File Detected",
          `${report.file.filename}: ${
            report.threatAssessmentV2?.displayClassification || report.assessment
          } (Risk ${report.threatAssessmentV2?.riskScore ?? report.pe?.suspiciousScore ?? 0}/100)`,
          "detection",
          `detect:${key}:${sha256 || "nohash"}`
        );
      }
    } catch (err) {
      this.warnings.push(
        `Automatic scan failed for "${item.filePath}": ${
          err instanceof Error ? err.message : "unknown error"
        }`
      );
    }
  }

  private recordHistory(
    source: "automatic" | "manual",
    filePath: string,
    report: LocalScanReport
  ): void {
    this.completedScans += 1;
    const isFlagged =
      report.assessment === "suspicious_detected" ||
      report.threatAssessmentV2?.detectionStatus === "suspicious" ||
      report.threatAssessmentV2?.detectionStatus === "known_malware_detected";
    if (isFlagged) {
      this.suspiciousCount += 1;
    }

    this.history.unshift({
      id: crypto.randomUUID(),
      source,
      filePath,
      scannedAt: new Date().toISOString(),
      report,
    });
    if (this.history.length > this.maxHistory) {
      this.history.length = this.maxHistory;
    }
  }

  dispose(): void {
    this.detachAllWatchers();
    this.clearTimers();
    this.isRunning = false;
  }
}

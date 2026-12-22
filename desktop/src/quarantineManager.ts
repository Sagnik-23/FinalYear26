import crypto from "crypto";
import fs from "fs";
import path from "path";
import { LocalScanReport } from "./agentWorker";

export type QuarantineStatus = "quarantined" | "restoring" | "restored" | "deleted";

export interface QuarantineEntry {
  id: string;
  storedFilename: string;
  originalFilename: string;
  originalPath: string;
  quarantinedAt: string;
  fileSize: number;
  sha256: string;
  classification: string;
  detectionStatus: string;
  riskScore: number;
  evidenceSummary: string[];
  status: QuarantineStatus;
  restoredAt?: string;
  restoredToPath?: string;
  pendingRestorePath?: string;
  deletedAt?: string;
  lastError?: string;
}

export interface QuarantineManifest {
  version: 1;
  entries: QuarantineEntry[];
}

export interface QuarantineOperationResult {
  ok: boolean;
  error?: string;
  conflict?: boolean;
  entry?: QuarantineEntry;
  restoredPath?: string;
  verifiedHash?: string;
}

function sha256File(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function isStrictlyInsideDir(candidatePath: string, baseDir: string): boolean {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(candidatePath);
  const sep = process.platform === "win32" ? "\\" : "/";
  const baseNorm = process.platform === "win32" ? resolvedBase.toLowerCase() : resolvedBase;
  const targetNorm = process.platform === "win32" ? resolvedTarget.toLowerCase() : resolvedTarget;
  const baseWithSep = baseNorm.endsWith(sep) ? baseNorm : baseNorm + sep;
  return targetNorm.startsWith(baseWithSep);
}

function formatFsError(err: unknown, fallback: string): string {
  if (!err || typeof err !== "object") return fallback;
  const e = err as NodeJS.ErrnoException;
  if (e.code === "EACCES" || e.code === "EPERM") {
    return `Permission denied (${e.code}). Choose a writable destination or check file permissions.`;
  }
  if (e.code === "EBUSY") {
    return "File is currently locked or in use by another process (EBUSY).";
  }
  if (e.code === "ENOSPC") {
    return "Not enough disk space to complete the operation (ENOSPC).";
  }
  if (e.code === "ENOENT") {
    return "Target path or file could not be found (ENOENT).";
  }
  return e.message || fallback;
}

/**
 * User-Controlled, Reversible Quarantine Manager (Phase 2.4.1 Hardened)
 *
 * Security & recovery guarantees:
 * - NEVER called automatically — strictly triggered by explicit user confirmation.
 * - Quarantine: copy -> SHA-256 verify -> atomic rename -> manifest save -> original unlink.
 * - Restore: verify stored hash -> copy to tmp -> verify tmp hash -> backup existing (if overwrite)
 *   -> move into place -> verify restored hash -> persist `restoring` state -> unlink stored copy
 *   -> persist `restored` state.
 * - Prevents concurrent double-restore/double-delete on the same record via `inFlightIds`.
 * - Recovers interrupted `restoring` entries and orphaned `.tmp` files safely on startup.
 * - Preserves backward compatibility with Phase 2.4 `quarantine-manifest.json` records.
 */
export class QuarantineManager {
  private readonly quarantineDir: string;
  private readonly manifestPath: string;
  private manifest: QuarantineManifest;
  private inFlightIds = new Set<string>();

  constructor(userDataDir: string) {
    this.quarantineDir = path.join(path.resolve(userDataDir), "quarantine-vault");
    this.manifestPath = path.join(path.resolve(userDataDir), "quarantine-manifest.json");
    fs.mkdirSync(this.quarantineDir, { recursive: true });
    this.manifest = this.loadManifest();
    this.cleanupInterruptedTemps();
    this.recoverInterruptedRestoresSync();
  }

  private loadManifest(): QuarantineManifest {
    try {
      if (fs.existsSync(this.manifestPath)) {
        const parsed = JSON.parse(
          fs.readFileSync(this.manifestPath, "utf8")
        ) as Partial<QuarantineManifest>;
        if (Array.isArray(parsed.entries)) {
          return {
            version: 1,
            entries: parsed.entries.filter(
              (e) => e && typeof e.id === "string" && typeof e.sha256 === "string"
            ),
          };
        }
      }
    } catch {
      // Fall back to empty in-memory manifest without overwriting disk file
    }
    return { version: 1, entries: [] };
  }

  private saveManifest(): void {
    const tmpPath = `${this.manifestPath}.tmp`;
    fs.mkdirSync(path.dirname(this.manifestPath), { recursive: true });
    fs.writeFileSync(tmpPath, JSON.stringify(this.manifest, null, 2), "utf8");
    fs.renameSync(tmpPath, this.manifestPath);
  }

  private cleanupInterruptedTemps(): void {
    try {
      const files = fs.readdirSync(this.quarantineDir);
      for (const name of files) {
        if (name.endsWith(".quarantine.tmp")) {
          const full = path.join(this.quarantineDir, name);
          if (isStrictlyInsideDir(full, this.quarantineDir)) {
            fs.rmSync(full, { force: true });
          }
        }
      }
    } catch {
      // Best-effort cleanup
    }
  }

  private sha256FileSync(filePath: string): string {
    return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
  }

  /**
   * Recover any entry left in `status: "restoring"` by a previous crash or forced exit.
   */
  private recoverInterruptedRestoresSync(): void {
    let changed = false;

    for (const entry of this.manifest.entries) {
      if (entry.status !== "restoring") continue;

      const storedPath = path.join(this.quarantineDir, entry.storedFilename);
      const targetPath = entry.pendingRestorePath || entry.originalPath;

      try {
        if (targetPath && fs.existsSync(targetPath)) {
          const destHash = this.sha256FileSync(targetPath);
          if (destHash === entry.sha256) {
            if (isStrictlyInsideDir(storedPath, this.quarantineDir) && fs.existsSync(storedPath)) {
              fs.rmSync(storedPath, { force: true });
            }
            entry.status = "restored";
            entry.restoredAt = entry.restoredAt || new Date().toISOString();
            entry.restoredToPath = targetPath;
            entry.pendingRestorePath = undefined;
            entry.lastError = undefined;
            changed = true;
            continue;
          }
        }

        // Destination did not complete cleanly — revert to quarantined if vault artifact exists
        if (fs.existsSync(storedPath)) {
          entry.status = "quarantined";
          entry.pendingRestorePath = undefined;
          entry.lastError =
            "Previous restoration was interrupted; quarantined copy was preserved safely.";
          changed = true;
        } else {
          entry.lastError =
            "Previous restoration was interrupted and neither stored nor target file matched expected hash.";
          changed = true;
        }
      } catch (err) {
        entry.lastError = formatFsError(err, "Failed to recover interrupted restoration.");
        changed = true;
      }
    }

    if (changed) {
      try {
        this.saveManifest();
      } catch {
        // Non-fatal during startup recovery
      }
    }
  }

  getQuarantineDir(): string {
    return this.quarantineDir;
  }

  listEntries(): QuarantineEntry[] {
    return this.manifest.entries.map((e) => ({ ...e }));
  }

  getEntry(id: string): QuarantineEntry | undefined {
    const found = this.manifest.entries.find((e) => e.id === id);
    return found ? { ...found } : undefined;
  }

  /**
   * Quarantine a user-confirmed file using copy -> verify -> rename -> manifest -> unlink.
   */
  async quarantineFile(
    sourcePath: string,
    report: LocalScanReport
  ): Promise<QuarantineOperationResult> {
    if (typeof sourcePath !== "string" || sourcePath.trim().length === 0 || sourcePath.includes("\0")) {
      return { ok: false, error: "Invalid source file path." };
    }

    const resolvedSource = path.resolve(sourcePath);
    if (isStrictlyInsideDir(resolvedSource, this.quarantineDir)) {
      return { ok: false, error: "File is already inside the quarantine vault." };
    }

    let stats: fs.Stats;
    try {
      stats = await fs.promises.lstat(resolvedSource);
    } catch (err) {
      return {
        ok: false,
        error: formatFsError(err, "Original file could not be accessed or no longer exists."),
      };
    }

    if (stats.isSymbolicLink() || !stats.isFile()) {
      return {
        ok: false,
        error: "Only regular files may be quarantined (symlinks and directories are rejected).",
      };
    }

    let actualHash: string;
    try {
      actualHash = await sha256File(resolvedSource);
    } catch (err) {
      return { ok: false, error: formatFsError(err, "Unable to hash original file.") };
    }

    const expectedHash = report.hashes?.sha256?.toLowerCase();
    if (expectedHash && actualHash !== expectedHash) {
      return {
        ok: false,
        error:
          "File contents changed since it was scanned (SHA-256 mismatch). Re-scan before quarantining.",
      };
    }

    const id = crypto.randomUUID();
    const storedFilename = `${id}.quarantine`;
    const tmpStoredPath = path.join(this.quarantineDir, `${storedFilename}.tmp`);
    const finalStoredPath = path.join(this.quarantineDir, storedFilename);

    if (
      !isStrictlyInsideDir(tmpStoredPath, this.quarantineDir) ||
      !isStrictlyInsideDir(finalStoredPath, this.quarantineDir)
    ) {
      return { ok: false, error: "Refused path escaping quarantine directory." };
    }

    try {
      await fs.promises.copyFile(resolvedSource, tmpStoredPath);

      const copiedHash = await sha256File(tmpStoredPath);
      if (copiedHash !== actualHash) {
        await fs.promises.rm(tmpStoredPath, { force: true });
        return {
          ok: false,
          error: "Integrity check failed after copying to quarantine. Original file left untouched.",
        };
      }

      await fs.promises.rename(tmpStoredPath, finalStoredPath);

      const entry: QuarantineEntry = {
        id,
        storedFilename,
        originalFilename: path.basename(resolvedSource),
        originalPath: resolvedSource,
        quarantinedAt: new Date().toISOString(),
        fileSize: stats.size,
        sha256: actualHash,
        classification:
          report.threatAssessmentV2?.displayClassification || report.assessment || "Unknown",
        detectionStatus:
          report.threatAssessmentV2?.detectionStatus || report.assessment || "unknown",
        riskScore: report.threatAssessmentV2?.riskScore ?? report.pe?.suspiciousScore ?? 0,
        evidenceSummary: (report.threatAssessmentV2?.evidence || []).map((ev) => ev.signal),
        status: "quarantined",
      };

      this.manifest.entries.unshift(entry);
      this.saveManifest();

      try {
        await fs.promises.unlink(resolvedSource);
      } catch (unlinkErr) {
        entry.lastError = `Copied to quarantine, but original could not be removed: ${formatFsError(
          unlinkErr,
          "unknown error"
        )}`;
        this.saveManifest();
        return { ok: false, error: entry.lastError, entry: { ...entry } };
      }

      return { ok: true, entry: { ...entry }, verifiedHash: actualHash };
    } catch (err) {
      await fs.promises.rm(tmpStoredPath, { force: true }).catch(() => {});
      return {
        ok: false,
        error: `Quarantine operation failed; original file preserved. (${formatFsError(
          err,
          "unknown error"
        )})`,
      };
    }
  }

  /**
   * Restore a quarantined file to its original location or a user-chosen destination.
   * Never overwrites an existing file unless overwrite=true is explicitly passed.
   * Uses backup-protected overwrite on Windows so neither file is lost on failure.
   */
  async restoreFile(
    id: string,
    options: { destinationPath?: string; overwrite?: boolean } = {}
  ): Promise<QuarantineOperationResult> {
    if (this.inFlightIds.has(id)) {
      return { ok: false, error: "An operation is already in progress for this file." };
    }

    const entry = this.manifest.entries.find((e) => e.id === id);
    if (!entry) {
      return { ok: false, error: "Quarantine record not found." };
    }
    if (entry.status === "deleted") {
      return { ok: false, error: "Quarantined file was permanently deleted and cannot be restored." };
    }
    if (entry.status === "restored") {
      return {
        ok: false,
        error: `File was already restored to "${entry.restoredToPath || entry.originalPath}".`,
        entry: { ...entry },
      };
    }

    const storedPath = path.join(this.quarantineDir, entry.storedFilename);
    if (!isStrictlyInsideDir(storedPath, this.quarantineDir)) {
      return { ok: false, error: "Stored quarantine path failed containment check." };
    }

    this.inFlightIds.add(id);
    let tmpDest = "";
    let backupPath = "";
    let backedUpExisting = false;

    try {
      let storedStats: fs.Stats;
      try {
        storedStats = await fs.promises.lstat(storedPath);
      } catch (err) {
        return {
          ok: false,
          error: `Quarantined artifact is missing from disk (${formatFsError(err, "ENOENT")}).`,
        };
      }
      if (storedStats.isSymbolicLink() || !storedStats.isFile()) {
        return { ok: false, error: "Quarantined artifact is invalid (not a regular file)." };
      }

      const storedHash = await sha256File(storedPath);
      if (storedHash.toLowerCase() !== entry.sha256.toLowerCase()) {
        entry.lastError = "Quarantined file hash mismatch detected before restoration.";
        this.saveManifest();
        return {
          ok: false,
          error:
            "Integrity verification failed: quarantined file hash does not match recorded SHA-256.",
          entry: { ...entry },
        };
      }

      const targetRaw = options.destinationPath || entry.originalPath;
      if (typeof targetRaw !== "string" || !targetRaw.trim() || targetRaw.includes("\0")) {
        return { ok: false, error: "Invalid restoration destination path." };
      }

      const destPath = path.resolve(targetRaw);
      if (isStrictlyInsideDir(destPath, this.quarantineDir)) {
        return { ok: false, error: "Cannot restore a file inside the quarantine vault." };
      }

      const destExists = fs.existsSync(destPath);
      if (destExists && !options.overwrite) {
        return {
          ok: false,
          conflict: true,
          error: `A file already exists at "${destPath}". Confirm overwrite or choose another destination.`,
          entry: { ...entry },
        };
      }

      // Ensure original/target directory exists (handles deleted original folders cleanly)
      await fs.promises.mkdir(path.dirname(destPath), { recursive: true });

      tmpDest = `${destPath}.peguardian-restore-${crypto.randomBytes(4).toString("hex")}.tmp`;
      await fs.promises.copyFile(storedPath, tmpDest);

      const tmpHash = await sha256File(tmpDest);
      if (tmpHash.toLowerCase() !== entry.sha256.toLowerCase()) {
        await fs.promises.rm(tmpDest, { force: true }).catch(() => {});
        tmpDest = "";
        return {
          ok: false,
          error: "Restored temp file hash verification failed. Quarantined copy remains intact.",
          entry: { ...entry },
        };
      }

      // Record intermediate `restoring` state so crashes are recoverable
      entry.status = "restoring";
      entry.pendingRestorePath = destPath;
      entry.lastError = undefined;
      this.saveManifest();

      // Backup existing file before overwrite on Windows so neither file is lost on error
      if (destExists && options.overwrite) {
        backupPath = `${destPath}.peguardian-bak-${crypto.randomBytes(4).toString("hex")}`;
        await fs.promises.rename(destPath, backupPath);
        backedUpExisting = true;
      }

      await fs.promises.rename(tmpDest, destPath);
      tmpDest = "";

      const finalHash = await sha256File(destPath);
      if (finalHash.toLowerCase() !== entry.sha256.toLowerCase()) {
        // Restore backup if we replaced an existing file
        await fs.promises.rm(destPath, { force: true }).catch(() => {});
        if (backedUpExisting && backupPath) {
          await fs.promises.rename(backupPath, destPath).catch(() => {});
          backedUpExisting = false;
        }
        entry.status = "quarantined";
        entry.pendingRestorePath = undefined;
        entry.lastError = "Final restored hash mismatch; quarantined copy preserved.";
        this.saveManifest();
        return { ok: false, error: entry.lastError, entry: { ...entry } };
      }

      // Finalized target matches SHA-256 — remove backup and quarantined copy safely
      if (backedUpExisting && backupPath) {
        await fs.promises.rm(backupPath, { force: true }).catch(() => {});
        backedUpExisting = false;
      }
      await fs.promises.unlink(storedPath);

      entry.status = "restored";
      entry.restoredAt = new Date().toISOString();
      entry.restoredToPath = destPath;
      entry.pendingRestorePath = undefined;
      entry.lastError = undefined;
      this.saveManifest();

      return { ok: true, entry: { ...entry }, restoredPath: destPath, verifiedHash: finalHash };
    } catch (err) {
      if (tmpDest) {
        await fs.promises.rm(tmpDest, { force: true }).catch(() => {});
      }
      if (backedUpExisting && backupPath && !fs.existsSync(entry.pendingRestorePath || "")) {
        await fs.promises.rename(backupPath, entry.pendingRestorePath || entry.originalPath).catch(() => {});
      }
      // Keep quarantined copy intact on failure
      if (fs.existsSync(storedPath)) {
        entry.status = "quarantined";
      }
      entry.pendingRestorePath = undefined;
      entry.lastError = `Restoration failed; quarantined copy remains intact. (${formatFsError(
        err,
        "unknown error"
      )})`;
      try {
        this.saveManifest();
      } catch {
        // Ignore secondary save failure
      }
      return { ok: false, error: entry.lastError, entry: { ...entry } };
    } finally {
      this.inFlightIds.delete(id);
    }
  }

  /**
   * Permanently delete a quarantined file after explicit user confirmation.
   */
  async deletePermanently(id: string): Promise<QuarantineOperationResult> {
    if (this.inFlightIds.has(id)) {
      return { ok: false, error: "An operation is already in progress for this file." };
    }

    const entry = this.manifest.entries.find((e) => e.id === id);
    if (!entry) {
      return { ok: false, error: "Quarantine record not found." };
    }
    if (entry.status === "deleted") {
      return { ok: false, error: "Quarantined file was already deleted.", entry: { ...entry } };
    }

    const storedPath = path.join(this.quarantineDir, entry.storedFilename);
    if (!isStrictlyInsideDir(storedPath, this.quarantineDir)) {
      return { ok: false, error: "Stored quarantine path failed containment check." };
    }

    this.inFlightIds.add(id);
    try {
      if (fs.existsSync(storedPath)) {
        await fs.promises.unlink(storedPath);
      }
      entry.status = "deleted";
      entry.deletedAt = new Date().toISOString();
      entry.pendingRestorePath = undefined;
      entry.lastError = undefined;
      this.saveManifest();
      return { ok: true, entry: { ...entry } };
    } catch (err) {
      entry.lastError = `Permanent deletion failed: ${formatFsError(err, "unknown error")}`;
      this.saveManifest();
      return { ok: false, error: entry.lastError, entry: { ...entry } };
    } finally {
      this.inFlightIds.delete(id);
    }
  }
}

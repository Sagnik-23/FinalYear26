import crypto from "crypto";
import fs from "fs";
import path from "path";
import { app, BrowserWindow, Menu, Notification, dialog, ipcMain, session, shell } from "electron";
import {
  DESKTOP_CONFIG,
  buildContentSecurityPolicy,
  isAllowedExternalUrl,
  isTrustedSenderUrl,
  resolveAllowedApiOrigin,
  resolveAppIconPath,
  resolveRendererOrigin,
} from "./config";
import { buildApplicationMenu } from "./menu";
import { UtilityProcessAgentManager } from "./agentManager";
import { FolderMonitorService } from "./folderMonitor";
import { QuarantineManager } from "./quarantineManager";
import { PackagedStaticServer, startPackagedStaticServer } from "./staticServer";
import { LocalScanReport, MAX_SCAN_FILE_BYTES } from "./agentWorker";

interface SelectedSampleEntry {
  samplePath: string;
  filename: string;
  fileSize: number;
  extension: string;
  expiresAt: number;
  lastReport?: LocalScanReport;
}

const SELECTION_TTL_MS = 15 * 60 * 1000;
const APP_USER_MODEL_ID = "com.peguardian.desktop";

// Required on Windows 10/11 so native Electron Toast notifications actually display
// in both development and packaged builds (must match electron-builder `appId`).
if (process.platform === "win32") {
  app.setAppUserModelId(APP_USER_MODEL_ID);
}

const activeNotifications = new Set<Notification>();
const selectionAllowlist = new Map<string, SelectedSampleEntry>();
const agentManager = new UtilityProcessAgentManager();
let folderMonitor: FolderMonitorService | null = null;
let quarantineManager: QuarantineManager | null = null;
let staticServer: PackagedStaticServer | null = null;

let mainWindow: BrowserWindow | null = null;
let isShuttingDown = false;
let activeRendererUrl = "";
let activeRendererOrigin = "";

const allowedApiOrigin = resolveAllowedApiOrigin();
const appIconPath = resolveAppIconPath();

function dispatchNativeNotification(
  title: string,
  body: string
): { delivered: boolean; error?: string } {
  if (!Notification.isSupported()) {
    return { delivered: false, error: "Electron Notification API reports unsupported on this OS." };
  }

  try {
    const notification = new Notification({
      title,
      body,
      icon: appIconPath,
      urgency: "normal",
    });

    // Retain reference until closed/failed so V8 cannot GC the toast prematurely on Windows
    activeNotifications.add(notification);

    const cleanup = () => {
      activeNotifications.delete(notification);
    };

    notification.on("close", cleanup);
    notification.on("failed", (_event, errorMessage) => {
      cleanup();
      const reason = errorMessage || "Windows rejected or suppressed the notification.";
      console.error(`[Notification failed] ${reason}`);
      folderMonitor?.recordExternalNotificationError(reason);
    });

    notification.show();
    return { delivered: true };
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Failed to create native notification.";
    console.error(`[Notification exception] ${reason}`);
    return { delivered: false, error: reason };
  }
}

function initFolderMonitor(): FolderMonitorService {
  if (folderMonitor) return folderMonitor;
  const configPath = path.join(app.getPath("userData"), "monitoring-config.json");
  folderMonitor = new FolderMonitorService({
    configPath,
    scanFile: (filePath, originalFilename) => agentManager.scanFile(filePath, originalFilename),
    isNotificationsSupported: () => Notification.isSupported(),
    onNotify: (title, body) => dispatchNativeNotification(title, body),
  });
  return folderMonitor;
}

function initQuarantineManager(): QuarantineManager {
  if (!quarantineManager) {
    quarantineManager = new QuarantineManager(app.getPath("userData"));
  }
  return quarantineManager;
}

function pruneExpiredSelections(): void {
  const now = Date.now();
  for (const [id, entry] of selectionAllowlist.entries()) {
    if (now >= entry.expiresAt) {
      selectionAllowlist.delete(id);
    }
  }
}

async function confirmAndQuarantine(sourcePath: string, report: LocalScanReport) {
  const win = mainWindow;
  const v2 = report.threatAssessmentV2;
  const classification = v2?.displayClassification || report.assessment || "Unknown";
  const riskScore = v2?.riskScore ?? report.pe?.suspiciousScore ?? 0;
  const evidenceLines = (v2?.evidence || []).slice(0, 6).map((e) => `• ${e.signal} (${e.appliedPoints > 0 ? "+" : ""}${e.appliedPoints})`);
  const detailLines = [
    `File: ${path.basename(sourcePath)}`,
    `Original location: ${sourcePath}`,
    `SHA-256: ${report.hashes?.sha256 || "Unavailable"}`,
    `Classification: ${classification}`,
    `Risk score: ${riskScore}/100 (heuristic score, not probability)`,
    ...(evidenceLines.length > 0 ? ["", "Evidence:", ...evidenceLines] : []),
    "",
    "WARNING: Static analysis heuristics can produce false positives. Quarantine moves the file into PE Guardian's vault where it can be restored later. Cancelling leaves the file untouched.",
  ];

  const options: Electron.MessageBoxOptions = {
    type: "warning",
    title: "Confirm Quarantine",
    message: `Move "${path.basename(sourcePath)}" to Quarantine?`,
    detail: detailLines.join("\n"),
    buttons: ["Cancel", "Quarantine File"],
    defaultId: 0,
    cancelId: 0,
  };

  const decision = win
    ? await dialog.showMessageBox(win, options)
    : await dialog.showMessageBox(options);

  if (decision.response !== 1) {
    return { canceled: true, ok: false, entries: initQuarantineManager().listEntries() };
  }

  const result = await initQuarantineManager().quarantineFile(sourcePath, report);
  return {
    canceled: false,
    ...result,
    entries: initQuarantineManager().listEntries(),
  };
}

// Single-instance lock prevents conflicting desktop windows
const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
}

async function waitForFrontendReady(url: string, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline && !isShuttingDown) {
    try {
      const response = await fetch(url, { method: "GET" });
      if (response.ok || response.status < 500) {
        return true;
      }
    } catch {
      // Server not ready yet
    }
    await new Promise((resolve) => setTimeout(resolve, DESKTOP_CONFIG.startupPollIntervalMs));
  }
  return false;
}

function registerSessionSecurityHandlers(): void {
  const defaultSession = session.defaultSession;
  const cspHeader = buildContentSecurityPolicy(activeRendererOrigin, allowedApiOrigin);

  // Inject strict Content Security Policy only on renderer origin document responses
  defaultSession.webRequest.onHeadersReceived((details, callback) => {
    if (!isTrustedSenderUrl(details.url, activeRendererOrigin)) {
      callback({ responseHeaders: details.responseHeaders });
      return;
    }
    const responseHeaders = { ...(details.responseHeaders || {}) };
    delete responseHeaders["content-security-policy"];
    delete responseHeaders["Content-Security-Policy"];
    responseHeaders["Content-Security-Policy"] = [cspHeader];
    callback({ responseHeaders });
  });

  // Deny all browser permission requests (camera, microphone, geolocation, etc.)
  defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => {
    callback(false);
  });
}

function registerValidatedIpcHandlers(): void {
  const assertTrustedSender = (senderUrl: string): void => {
    if (!isTrustedSenderUrl(senderUrl, activeRendererOrigin)) {
      throw new Error("Untrusted IPC sender origin");
    }
  };

  ipcMain.handle("desktop:get-app-info", (event) => {
    assertTrustedSender(event.senderFrame?.url || "");
    return {
      name: DESKTOP_CONFIG.appName,
      version: app.getVersion(),
      platform: process.platform,
      isPackaged: app.isPackaged,
      electronVersion: process.versions.electron,
    };
  });

  ipcMain.handle("desktop:get-agent-status", (event) => {
    assertTrustedSender(event.senderFrame?.url || "");
    return agentManager.getStatus();
  });

  ipcMain.handle("desktop:restart-agent", async (event) => {
    assertTrustedSender(event.senderFrame?.url || "");
    const status = await agentManager.restart();
    folderMonitor?.recover();
    return status;
  });

  ipcMain.handle("desktop:get-monitoring-state", (event) => {
    assertTrustedSender(event.senderFrame?.url || "");
    return initFolderMonitor().getState();
  });

  ipcMain.handle("desktop:add-monitored-folder", async (event) => {
    assertTrustedSender(event.senderFrame?.url || "");
    const win = mainWindow;
    const dialogOptions: Electron.OpenDialogOptions = {
      title: "Select Folder to Monitor",
      properties: ["openDirectory"],
    };
    const result = win
      ? await dialog.showOpenDialog(win, dialogOptions)
      : await dialog.showOpenDialog(dialogOptions);

    if (result.canceled || result.filePaths.length === 0) {
      return { canceled: true };
    }
    const added = await initFolderMonitor().addFolder(result.filePaths[0]);
    return {
      canceled: false,
      ...added,
      state: initFolderMonitor().getState(),
    };
  });

  ipcMain.handle("desktop:remove-monitored-folder", (event, rawId: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    if (typeof rawId !== "string" || !rawId.trim()) {
      throw new Error("Invalid folder ID.");
    }
    initFolderMonitor().removeFolder(rawId.trim());
    return initFolderMonitor().getState();
  });

  ipcMain.handle("desktop:set-folder-enabled", (event, rawId: unknown, enabled: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    if (typeof rawId !== "string" || !rawId.trim() || typeof enabled !== "boolean") {
      throw new Error("Invalid folder toggle arguments.");
    }
    initFolderMonitor().setFolderEnabled(rawId.trim(), enabled);
    return initFolderMonitor().getState();
  });

  ipcMain.handle("desktop:set-monitoring-action", (event, rawAction: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    const monitor = initFolderMonitor();
    if (rawAction === "start") monitor.start();
    else if (rawAction === "pause") monitor.pause();
    else if (rawAction === "resume") monitor.resume();
    else if (rawAction === "stop") monitor.stop();
    else throw new Error("Invalid monitoring action.");
    return monitor.getState();
  });

  ipcMain.handle("desktop:set-notifications-enabled", (event, enabled: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    if (typeof enabled !== "boolean") {
      throw new Error("Invalid notification preference.");
    }
    const monitor = initFolderMonitor();
    monitor.setNotificationsEnabled(enabled);
    return monitor.getState();
  });

  ipcMain.handle("desktop:clear-detection-history", (event) => {
    assertTrustedSender(event.senderFrame?.url || "");
    const monitor = initFolderMonitor();
    monitor.clearHistory();
    return monitor.getState();
  });

  ipcMain.handle("desktop:select-scan-file", async (event) => {
    assertTrustedSender(event.senderFrame?.url || "");
    pruneExpiredSelections();

    const win = mainWindow;
    const dialogOptions: Electron.OpenDialogOptions = {
      title: "Select Windows PE File for Static Scan",
      properties: ["openFile"],
      filters: [
        { name: "Windows PE Binaries (*.exe, *.dll, *.sys)", extensions: ["exe", "dll", "sys"] },
        { name: "All Files (*.*)", extensions: ["*"] },
      ],
    };

    const result = win
      ? await dialog.showOpenDialog(win, dialogOptions)
      : await dialog.showOpenDialog(dialogOptions);

    if (result.canceled || result.filePaths.length === 0) {
      return { canceled: true };
    }

    const selectedPath = result.filePaths[0];
    let stats: fs.Stats;
    try {
      stats = await fs.promises.lstat(selectedPath);
    } catch {
      return { canceled: false, error: "Selected file could not be accessed." };
    }

    if (stats.isSymbolicLink() || !stats.isFile()) {
      return { canceled: false, error: "Only regular files may be scanned." };
    }

    const filename = path.basename(selectedPath);
    const extension = path.extname(filename).toLowerCase();
    const selectionId = crypto.randomUUID();

    selectionAllowlist.set(selectionId, {
      samplePath: selectedPath,
      filename,
      fileSize: stats.size,
      extension,
      expiresAt: Date.now() + SELECTION_TTL_MS,
    });

    const warnings: string[] = [];
    if (stats.size > MAX_SCAN_FILE_BYTES) {
      warnings.push(
        `File exceeds maximum local scan limit of ${MAX_SCAN_FILE_BYTES / (1024 * 1024)} MB.`
      );
    }

    return {
      canceled: false,
      selection: {
        selectionId,
        filename,
        fileSize: stats.size,
        extension,
        fileType:
          extension === ".exe"
            ? "Windows Executable (.exe)"
            : extension === ".dll"
            ? "Dynamic Link Library (.dll)"
            : extension === ".sys"
            ? "System Driver (.sys)"
            : `Unsupported (${extension || "no extension"})`,
        warnings,
      },
    };
  });

  ipcMain.handle("desktop:start-local-scan", async (event, rawSelectionId: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    pruneExpiredSelections();

    if (typeof rawSelectionId !== "string" || rawSelectionId.trim().length === 0) {
      throw new Error("Invalid scan selection identifier.");
    }

    const entry = selectionAllowlist.get(rawSelectionId.trim());
    if (!entry) {
      throw new Error("Selected file session expired or is invalid. Please select the file again.");
    }

    const report = await agentManager.scanFile(entry.samplePath, entry.filename);
    entry.lastReport = report;
    folderMonitor?.recordManualScan(entry.samplePath, report);
    return report;
  });

  ipcMain.handle("desktop:list-quarantine", (event) => {
    assertTrustedSender(event.senderFrame?.url || "");
    return initQuarantineManager().listEntries();
  });

  ipcMain.handle("desktop:quarantine-from-selection", async (event, rawSelectionId: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    pruneExpiredSelections();

    if (typeof rawSelectionId !== "string" || !rawSelectionId.trim()) {
      throw new Error("Invalid selection ID.");
    }
    const entry = selectionAllowlist.get(rawSelectionId.trim());
    if (!entry || !entry.lastReport) {
      return {
        canceled: false,
        ok: false,
        error: "Scan record expired or not found. Re-scan the file before quarantining.",
        entries: initQuarantineManager().listEntries(),
      };
    }

    return confirmAndQuarantine(entry.samplePath, entry.lastReport);
  });

  ipcMain.handle("desktop:quarantine-from-history", async (event, rawHistoryId: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    if (typeof rawHistoryId !== "string" || !rawHistoryId.trim()) {
      throw new Error("Invalid history entry ID.");
    }
    const histEntry = initFolderMonitor()
      .getState()
      .history.find((h) => h.id === rawHistoryId.trim());
    if (!histEntry) {
      return {
        canceled: false,
        ok: false,
        error: "Detection history entry not found.",
        entries: initQuarantineManager().listEntries(),
      };
    }

    return confirmAndQuarantine(histEntry.filePath, histEntry.report);
  });

  ipcMain.handle("desktop:restore-quarantine-item", async (event, rawId: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    if (typeof rawId !== "string" || !rawId.trim()) {
      throw new Error("Invalid quarantine entry ID.");
    }

    const mgr = initQuarantineManager();
    const entry = mgr.getEntry(rawId.trim());
    if (!entry) {
      return { ok: false, error: "Quarantine record not found.", entries: mgr.listEntries() };
    }

    let result = await mgr.restoreFile(entry.id);
    if (result.conflict) {
      const win = mainWindow;
      const conflictOpts: Electron.MessageBoxOptions = {
        type: "question",
        title: "Restore File — Destination Already Exists",
        message: `A file already exists at "${entry.originalPath}".`,
        detail: "Choose whether to pick another destination, overwrite the existing file, or cancel.",
        buttons: ["Cancel", "Choose Another Location", "Overwrite Existing"],
        defaultId: 0,
        cancelId: 0,
      };
      const choice = win
        ? await dialog.showMessageBox(win, conflictOpts)
        : await dialog.showMessageBox(conflictOpts);

      if (choice.response === 0) {
        return { canceled: true, ok: false, entries: mgr.listEntries() };
      } else if (choice.response === 1) {
        const saveOpts: Electron.SaveDialogOptions = {
          title: "Choose Restoration Destination",
          defaultPath: entry.originalFilename,
        };
        const saveRes = win
          ? await dialog.showSaveDialog(win, saveOpts)
          : await dialog.showSaveDialog(saveOpts);
        if (saveRes.canceled || !saveRes.filePath) {
          return { canceled: true, ok: false, entries: mgr.listEntries() };
        }
        result = await mgr.restoreFile(entry.id, {
          destinationPath: saveRes.filePath,
          overwrite: true,
        });
      } else if (choice.response === 2) {
        result = await mgr.restoreFile(entry.id, { overwrite: true });
      }
    }

    return {
      canceled: false,
      ...result,
      entries: mgr.listEntries(),
    };
  });

  ipcMain.handle("desktop:delete-quarantine-item", async (event, rawId: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    if (typeof rawId !== "string" || !rawId.trim()) {
      throw new Error("Invalid quarantine entry ID.");
    }
    const mgr = initQuarantineManager();
    const entry = mgr.getEntry(rawId.trim());
    if (!entry) {
      return { ok: false, error: "Quarantine record not found.", entries: mgr.listEntries() };
    }

    const win = mainWindow;
    const confirmOpts: Electron.MessageBoxOptions = {
      type: "warning",
      title: "Permanently Delete Quarantined File",
      message: `Permanently delete "${entry.originalFilename}" from Quarantine?`,
      detail: `SHA-256: ${entry.sha256}\n\nThis action cannot be undone.`,
      buttons: ["Cancel", "Delete Permanently"],
      defaultId: 0,
      cancelId: 0,
    };
    const decision = win
      ? await dialog.showMessageBox(win, confirmOpts)
      : await dialog.showMessageBox(confirmOpts);

    if (decision.response !== 1) {
      return { canceled: true, ok: false, entries: mgr.listEntries() };
    }

    const result = await mgr.deletePermanently(entry.id);
    return {
      canceled: false,
      ...result,
      entries: mgr.listEntries(),
    };
  });

  ipcMain.handle("desktop:open-external-safe", async (event, rawUrl: unknown) => {
    assertTrustedSender(event.senderFrame?.url || "");
    if (!isAllowedExternalUrl(rawUrl)) {
      return { allowed: false, reason: "Only valid https:// links may be opened externally." };
    }
    await shell.openExternal(rawUrl);
    return { allowed: true };
  });
}

function applyWindowNavigationGuards(win: BrowserWindow): void {
  win.webContents.on("will-navigate", (event, targetUrl) => {
    if (!isTrustedSenderUrl(targetUrl, activeRendererOrigin)) {
      event.preventDefault();
      if (isAllowedExternalUrl(targetUrl)) {
        void shell.openExternal(targetUrl);
      }
    }
  });

  win.webContents.setWindowOpenHandler(({ url }) => {
    if (isAllowedExternalUrl(url)) {
      void shell.openExternal(url);
    }
    return { action: "deny" };
  });

  win.on("page-title-updated", (event, title) => {
    event.preventDefault();
    const cleaned = title.trim().slice(0, 60);
    win.setTitle(
      cleaned && cleaned !== DESKTOP_CONFIG.appName
        ? `${DESKTOP_CONFIG.appName} — ${cleaned}`
        : DESKTOP_CONFIG.appName
    );
  });

  win.webContents.on("did-fail-load", (_event, errorCode, _errorDesc, _validatedUrl, isMainFrame) => {
    if (isMainFrame && errorCode !== -3 && !isShuttingDown) {
      void win.loadFile(path.join(__dirname, "splash.html"), { hash: "error" });
    }
  });
}

async function createMainWindow(): Promise<void> {
  const win = new BrowserWindow({
    width: DESKTOP_CONFIG.defaultWidth,
    height: DESKTOP_CONFIG.defaultHeight,
    minWidth: DESKTOP_CONFIG.minWidth,
    minHeight: DESKTOP_CONFIG.minHeight,
    title: DESKTOP_CONFIG.appName,
    icon: appIconPath,
    backgroundColor: "#000000",
    show: false,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      devTools: !app.isPackaged,
    },
  });

  mainWindow = win;
  applyWindowNavigationGuards(win);

  const menu = buildApplicationMenu({
    rendererOrigin: activeRendererOrigin,
    navigateTo: (targetUrl) => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        void mainWindow.loadURL(targetUrl);
      }
    },
    getWindow: () => mainWindow,
  });
  Menu.setApplicationMenu(menu);

  win.once("ready-to-show", () => {
    win.show();
  });

  win.on("closed", () => {
    mainWindow = null;
  });

  await win.loadFile(path.join(__dirname, "splash.html"));

  if (app.isPackaged) {
    if (!isShuttingDown) {
      await win.loadURL(activeRendererUrl);
    }
    return;
  }

  const ready = await waitForFrontendReady(activeRendererUrl, DESKTOP_CONFIG.startupHealthTimeoutMs);
  if (ready && !isShuttingDown) {
    await win.loadURL(activeRendererUrl);
  } else if (!isShuttingDown) {
    await win.loadFile(path.join(__dirname, "splash.html"), { hash: "error" });
    win.setTitle(`${DESKTOP_CONFIG.appName} — Startup Error`);
    win.show();
  }
}

app.whenReady().then(async () => {
  if (!gotSingleInstanceLock) return;

  if (app.isPackaged) {
    const webDir = path.join(process.resourcesPath, "web");
    staticServer = await startPackagedStaticServer(webDir);
    activeRendererUrl = staticServer.url;
    activeRendererOrigin = staticServer.origin;
  } else {
    const dev = resolveRendererOrigin();
    activeRendererUrl = dev.url;
    activeRendererOrigin = dev.origin;
  }

  registerSessionSecurityHandlers();
  registerValidatedIpcHandlers();
  initQuarantineManager();
  await agentManager.start();
  initFolderMonitor().recover();
  await createMainWindow();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      void createMainWindow();
    }
  });
});

app.on("before-quit", () => {
  isShuttingDown = true;
  selectionAllowlist.clear();
  folderMonitor?.dispose();
  void agentManager.stop();
  if (staticServer) {
    void staticServer.close();
    staticServer = null;
  }
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.quit();
  }
});

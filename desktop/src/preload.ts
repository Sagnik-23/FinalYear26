import { contextBridge, ipcRenderer } from "electron";

/**
 * Strictly scoped preload API exposed to the sandboxed renderer.
 * - Never exposes raw `ipcRenderer`, `fs`, `child_process`, `os`, or arbitrary channel invoke.
 * - All file, folder, and quarantine operations use opaque IDs and native dialogs in the main process.
 */
const desktopApi = {
  getAppInfo: () => ipcRenderer.invoke("desktop:get-app-info"),
  getAgentStatus: () => ipcRenderer.invoke("desktop:get-agent-status"),
  restartAgent: () => ipcRenderer.invoke("desktop:restart-agent"),
  selectScanFile: () => ipcRenderer.invoke("desktop:select-scan-file"),
  startLocalScan: (selectionId: string) => {
    if (typeof selectionId !== "string" || selectionId.trim().length === 0) {
      return Promise.reject(new Error("Invalid scan selection identifier."));
    }
    return ipcRenderer.invoke("desktop:start-local-scan", selectionId.trim());
  },
  getMonitoringState: () => ipcRenderer.invoke("desktop:get-monitoring-state"),
  addMonitoredFolder: () => ipcRenderer.invoke("desktop:add-monitored-folder"),
  removeMonitoredFolder: (folderId: string) => {
    if (typeof folderId !== "string" || folderId.trim().length === 0) {
      return Promise.reject(new Error("Invalid folder ID."));
    }
    return ipcRenderer.invoke("desktop:remove-monitored-folder", folderId.trim());
  },
  setFolderEnabled: (folderId: string, enabled: boolean) => {
    if (typeof folderId !== "string" || typeof enabled !== "boolean") {
      return Promise.reject(new Error("Invalid folder toggle arguments."));
    }
    return ipcRenderer.invoke("desktop:set-folder-enabled", folderId.trim(), enabled);
  },
  setMonitoringAction: (action: "start" | "pause" | "resume" | "stop") => {
    if (!["start", "pause", "resume", "stop"].includes(action)) {
      return Promise.reject(new Error("Invalid monitoring action."));
    }
    return ipcRenderer.invoke("desktop:set-monitoring-action", action);
  },
  setNotificationsEnabled: (enabled: boolean) => {
    if (typeof enabled !== "boolean") {
      return Promise.reject(new Error("Invalid notification preference."));
    }
    return ipcRenderer.invoke("desktop:set-notifications-enabled", enabled);
  },
  clearDetectionHistory: () => ipcRenderer.invoke("desktop:clear-detection-history"),
  listQuarantine: () => ipcRenderer.invoke("desktop:list-quarantine"),
  quarantineFromSelection: (selectionId: string) => {
    if (typeof selectionId !== "string" || selectionId.trim().length === 0) {
      return Promise.reject(new Error("Invalid selection ID."));
    }
    return ipcRenderer.invoke("desktop:quarantine-from-selection", selectionId.trim());
  },
  quarantineFromHistory: (historyId: string) => {
    if (typeof historyId !== "string" || historyId.trim().length === 0) {
      return Promise.reject(new Error("Invalid history entry ID."));
    }
    return ipcRenderer.invoke("desktop:quarantine-from-history", historyId.trim());
  },
  restoreQuarantineItem: (entryId: string) => {
    if (typeof entryId !== "string" || entryId.trim().length === 0) {
      return Promise.reject(new Error("Invalid quarantine entry ID."));
    }
    return ipcRenderer.invoke("desktop:restore-quarantine-item", entryId.trim());
  },
  deleteQuarantineItem: (entryId: string) => {
    if (typeof entryId !== "string" || entryId.trim().length === 0) {
      return Promise.reject(new Error("Invalid quarantine entry ID."));
    }
    return ipcRenderer.invoke("desktop:delete-quarantine-item", entryId.trim());
  },
  openExternalSafe: (url: string) => {
    if (typeof url !== "string") {
      return Promise.resolve({ allowed: false, reason: "Invalid URL argument" });
    }
    return ipcRenderer.invoke("desktop:open-external-safe", url);
  },
};

contextBridge.exposeInMainWorld("peGuardianDesktop", Object.freeze(desktopApi));

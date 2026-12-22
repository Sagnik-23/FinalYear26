"use client";

import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Bell,
  BellOff,
  FileSearch,
  FolderPlus,
  Loader2,
  Pause,
  Play,
  Shield,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import type {
  AuthenticodeSignatureAssessment,
  DetectionHistoryEntry,
  MonitoringStateSnapshot,
  ThreatDetectionStatus,
} from "@/types/desktop";

function compactSigBadge(sig?: AuthenticodeSignatureAssessment): {
  label: string;
  className: string;
} | null {
  if (!sig) return null;
  if (sig.verificationMethod === "unavailable") {
    return { label: "Sig Unavailable", className: "border-zinc-500/30 bg-zinc-800/60 text-zinc-400" };
  }
  if (!sig.signaturePresent && sig.cryptographicStatus === "not_signed") {
    return { label: "Unsigned", className: "border-zinc-500/30 bg-zinc-800/60 text-zinc-400" };
  }
  if (sig.cryptographicStatus === "invalid_or_modified") {
    return { label: "Sig Invalid", className: "border-red-500/40 bg-red-500/10 text-red-300" };
  }
  if (sig.trustStatus === "revoked") {
    return { label: "Sig Revoked", className: "border-red-500/50 bg-red-500/15 text-red-200" };
  }
  if (sig.cryptographicStatus === "valid" && sig.trustStatus === "trusted") {
    return { label: "Signed (Trusted)", className: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300" };
  }
  if (sig.trustStatus === "expired") {
    return { label: "Sig Expired", className: "border-yellow-500/30 bg-yellow-500/10 text-yellow-300" };
  }
  if (sig.trustStatus === "untrusted_chain") {
    return { label: "Sig Untrusted", className: "border-orange-500/30 bg-orange-500/10 text-orange-300" };
  }
  return { label: "Sig Incomplete", className: "border-yellow-500/30 bg-yellow-500/10 text-yellow-300" };
}

const STATUS_BADGES: Record<
  ThreatDetectionStatus,
  { label: string; className: string }
> = {
  no_suspicious_indicators: {
    label: "No Suspicious Indicators",
    className: "border-zinc-500/30 bg-zinc-500/10 text-zinc-200",
  },
  suspicious: {
    label: "Suspicious",
    className: "border-red-500/40 bg-red-500/10 text-red-300",
  },
  known_malware_detected: {
    label: "Known Malware Detected",
    className: "border-red-500/60 bg-red-500/20 text-red-200",
  },
  potentially_unwanted: {
    label: "Potentially Unwanted",
    className: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  },
  dual_use: {
    label: "Dual-Use Software",
    className: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
  },
  unknown: {
    label: "Unknown Classification",
    className: "border-zinc-500/30 bg-zinc-800/60 text-zinc-300",
  },
  incomplete: {
    label: "Incomplete Analysis",
    className: "border-yellow-500/30 bg-yellow-500/10 text-yellow-300",
  },
};

export default function MonitoringPage() {
  const [isDesktop, setIsDesktop] = useState<boolean | null>(null);
  const [state, setState] = useState<MonitoringStateSnapshot | null>(null);
  const [selectedEntry, setSelectedEntry] = useState<DetectionHistoryEntry | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const refreshState = useCallback(async () => {
    if (typeof window === "undefined" || !window.peGuardianDesktop) return;
    try {
      const snap = await window.peGuardianDesktop.getMonitoringState();
      setState(snap);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to load monitoring status.");
    }
  }, []);

  useEffect(() => {
    const desktopAvailable = typeof window !== "undefined" && Boolean(window.peGuardianDesktop);
    setIsDesktop(desktopAvailable);
    if (!desktopAvailable) return;

    void refreshState();
    const timer = setInterval(() => {
      void refreshState();
    }, 2500);
    return () => clearInterval(timer);
  }, [refreshState]);

  const handleAddFolder = async () => {
    if (!window.peGuardianDesktop) return;
    setErrorMessage(null);
    try {
      const res = await window.peGuardianDesktop.addMonitoredFolder();
      if (res.canceled) return;
      if (res.ok === false) {
        setErrorMessage(res.error || "Unable to add folder.");
      }
      if (res.state) setState(res.state);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to add folder.");
    }
  };

  const handleRemoveFolder = async (folderId: string) => {
    if (!window.peGuardianDesktop) return;
    const snap = await window.peGuardianDesktop.removeMonitoredFolder(folderId);
    setState(snap);
  };

  const handleToggleFolder = async (folderId: string, enabled: boolean) => {
    if (!window.peGuardianDesktop) return;
    const snap = await window.peGuardianDesktop.setFolderEnabled(folderId, enabled);
    setState(snap);
  };

  const handleAction = async (action: "start" | "pause" | "resume" | "stop") => {
    if (!window.peGuardianDesktop) return;
    setErrorMessage(null);
    const snap = await window.peGuardianDesktop.setMonitoringAction(action);
    setState(snap);
  };

  const handleToggleNotifications = async () => {
    if (!window.peGuardianDesktop || !state) return;
    const snap = await window.peGuardianDesktop.setNotificationsEnabled(
      !state.notificationsEnabled
    );
    setState(snap);
  };

  const handleClearHistory = async () => {
    if (!window.peGuardianDesktop) return;
    const snap = await window.peGuardianDesktop.clearDetectionHistory();
    setState(snap);
    setSelectedEntry(null);
  };

  if (isDesktop === null) {
    return (
      <div className="flex min-h-[70vh] items-center justify-center bg-black text-white">
        <Loader2 className="h-8 w-8 animate-spin text-emerald-400" />
      </div>
    );
  }

  if (!isDesktop) {
    return (
      <div className="min-h-screen bg-black px-6 py-20 text-white">
        <div className="mx-auto max-w-2xl rounded-3xl border border-white/10 bg-white/5 p-10 text-center">
          <Shield className="mx-auto mb-5 h-10 w-10 text-emerald-400" />
          <h1 className="text-3xl font-black">Desktop Folder Protection</h1>
          <p className="mt-4 text-zinc-400">
            Real-time folder monitoring runs locally inside the PE Guardian Electron desktop app.
          </p>
          <div className="mt-8 flex justify-center gap-4">
            <Link
              href="/upload"
              className="rounded-xl bg-emerald-500 px-6 py-3 font-semibold text-black hover:bg-emerald-400"
            >
              Web Upload
            </Link>
            <Link
              href="/dashboard"
              className="rounded-xl border border-white/10 bg-white/5 px-6 py-3 font-semibold text-white hover:bg-white/10"
            >
              Dashboard
            </Link>
          </div>
        </div>
      </div>
    );
  }

  const badgeForEntry = (entry: DetectionHistoryEntry) => {
    const v2 = entry.report.threatAssessmentV2?.detectionStatus;
    if (v2 && STATUS_BADGES[v2]) return STATUS_BADGES[v2];
    if (entry.report.assessment === "suspicious_detected") return STATUS_BADGES.suspicious;
    if (entry.report.assessment === "analysis_incomplete") return STATUS_BADGES.incomplete;
    if (entry.report.assessment === "unsupported_or_invalid") return STATUS_BADGES.unknown;
    return STATUS_BADGES.no_suspicious_indicators;
  };

  return (
    <div className="relative min-h-screen overflow-hidden bg-black pb-20 text-white">
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_top,rgba(0,255,170,0.12),transparent_35%)]" />
      <div className="relative z-10 mx-auto max-w-7xl px-6 py-12">
        {/* Header & Primary Controls */}
        <div className="mb-8 flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-emerald-400">
              Real-Time Folder Monitoring
            </p>
            <h1 className="text-4xl font-black sm:text-5xl">Protection Dashboard</h1>
            <p className="mt-2 max-w-2xl text-sm text-zinc-400">
              Monitors user-selected folders for new or modified Windows PE files using read-only
              static analysis. Never executes, deletes, or quarantines files automatically.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {!state?.enabled ? (
              <button
                onClick={() => void handleAction("start")}
                className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-black hover:bg-emerald-400"
              >
                <Play className="h-4 w-4" /> Enable Monitoring
              </button>
            ) : state.paused ? (
              <button
                onClick={() => void handleAction("resume")}
                className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-black hover:bg-emerald-400"
              >
                <Play className="h-4 w-4" /> Resume
              </button>
            ) : (
              <button
                onClick={() => void handleAction("pause")}
                className="inline-flex items-center gap-2 rounded-xl border border-yellow-500/30 bg-yellow-500/10 px-5 py-2.5 text-sm font-semibold text-yellow-300 hover:bg-yellow-500/20"
              >
                <Pause className="h-4 w-4" /> Pause
              </button>
            )}

            <button
              onClick={() => void handleToggleNotifications()}
              className="inline-flex items-center gap-2 rounded-xl border border-white/10 bg-white/5 px-4 py-2.5 text-sm text-zinc-300 hover:bg-white/10"
            >
              {state?.notificationsEnabled ? (
                <>
                  <Bell className="h-4 w-4 text-emerald-400" /> Alerts On
                </>
              ) : (
                <>
                  <BellOff className="h-4 w-4 text-zinc-500" /> Alerts Off
                </>
              )}
            </button>

            <Link
              href="/scan"
              className="inline-flex items-center gap-2 rounded-xl border border-white/10 bg-white/5 px-4 py-2.5 text-sm text-zinc-200 hover:bg-white/10"
            >
              <FileSearch className="h-4 w-4" /> Manual Scan
            </Link>
          </div>
        </div>

        {errorMessage && (
          <div className="mb-6 flex items-center gap-2 rounded-2xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* KPI Cards */}
        <div className="mb-8 grid grid-cols-2 gap-4 lg:grid-cols-5">
          <div className="rounded-2xl border border-white/10 bg-white/5 p-5">
            <p className="text-xs uppercase text-zinc-500">Status</p>
            <p
              className={`mt-2 text-lg font-black ${
                state?.running
                  ? "text-emerald-400"
                  : state?.paused
                  ? "text-yellow-400"
                  : "text-zinc-400"
              }`}
            >
              {state?.running ? "Active" : state?.paused ? "Paused" : "Stopped"}
            </p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-white/5 p-5">
            <p className="text-xs uppercase text-zinc-500">Folders</p>
            <p className="mt-2 text-2xl font-black">{state?.folders.length ?? 0}</p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-white/5 p-5">
            <p className="text-xs uppercase text-zinc-500">Queue / Active</p>
            <p className="mt-2 text-2xl font-black">
              {state?.queueLength ?? 0} / {state?.activeScans ?? 0}
            </p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-white/5 p-5">
            <p className="text-xs uppercase text-zinc-500">Completed Scans</p>
            <p className="mt-2 text-2xl font-black">{state?.completedScans ?? 0}</p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-white/5 p-5">
            <p className="text-xs uppercase text-zinc-500">Suspicious Flagged</p>
            <p className="mt-2 text-2xl font-black text-red-400">{state?.suspiciousCount ?? 0}</p>
          </div>
        </div>

        {/* Monitored Folders */}
        <div className="mb-8 rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
          <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-xl font-bold">Monitored Folders</h2>
            <button
              onClick={() => void handleAddFolder()}
              className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 text-sm font-semibold text-emerald-300 hover:bg-emerald-500/20"
            >
              <FolderPlus className="h-4 w-4" /> Add Folder
            </button>
          </div>

          {!state || state.folders.length === 0 ? (
            <p className="py-6 text-center text-sm text-zinc-500">
              No folders configured. Click &ldquo;Add Folder&rdquo; to select a directory.
            </p>
          ) : (
            <div className="space-y-3">
              {state.folders.map((folder) => (
                <div
                  key={folder.id}
                  className="flex flex-col gap-3 rounded-2xl border border-white/10 bg-black/30 p-4 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <p className="break-all font-mono text-sm text-white">{folder.path}</p>
                    <p className="mt-1 text-xs text-zinc-500">
                      {folder.available ? "Available" : `Unavailable: ${folder.lastError || "Disconnected"}`}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      onClick={() => void handleToggleFolder(folder.id, !folder.enabled)}
                      className={`rounded-lg border px-3 py-1.5 text-xs font-semibold ${
                        folder.enabled
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                          : "border-white/10 bg-white/5 text-zinc-400"
                      }`}
                    >
                      {folder.enabled ? "Enabled" : "Disabled"}
                    </button>
                    <button
                      onClick={() => void handleRemoveFolder(folder.id)}
                      className="rounded-lg border border-white/10 p-1.5 text-zinc-400 hover:border-red-500/40 hover:text-red-400"
                      title="Remove folder"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Notification Support Status */}
        {state && !state.notificationsSupported && (
          <div className="mb-6 flex items-center gap-2 rounded-2xl border border-orange-500/30 bg-orange-500/10 p-4 text-xs text-orange-200">
            <BellOff className="h-4 w-4 shrink-0 text-orange-400" />
            <span>
              Native Windows desktop notifications are unavailable in this environment. Meaningful
              security and monitoring alerts are shown in the In-App Alerts panel below.
            </span>
          </div>
        )}

        {/* In-App Alerts Fallback Panel */}
        {state && state.alerts && state.alerts.length > 0 && (
          <div className="mb-8 rounded-3xl border border-white/10 bg-white/5 p-5 backdrop-blur-xl">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-bold text-white">
                <ShieldAlert className="h-4 w-4 text-yellow-400" /> Recent Alerts (
                {state.alerts.length})
              </div>
              <span className="text-xs text-zinc-500">
                Native toast: {state.notificationsSupported ? "Supported" : "Unavailable"} • Alerts:{" "}
                {state.notificationsEnabled ? "On" : "Off"}
              </span>
            </div>
            <div className="space-y-2">
              {state.alerts.slice(0, 5).map((alert) => (
                <div
                  key={alert.id}
                  className={`rounded-2xl border p-3 text-xs ${
                    alert.kind === "detection"
                      ? "border-red-500/30 bg-red-500/10 text-red-200"
                      : alert.kind === "error"
                      ? "border-orange-500/30 bg-orange-500/10 text-orange-200"
                      : "border-yellow-500/30 bg-yellow-500/10 text-yellow-200"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold">{alert.title}</span>
                    <span className="text-[10px] text-zinc-400">
                      {new Date(alert.createdAt).toLocaleTimeString()} •{" "}
                      {alert.nativeDelivered ? "Toast sent" : "In-app only"}
                    </span>
                  </div>
                  <p className="mt-1 text-zinc-200">{alert.body}</p>
                  {alert.deliveryError && (
                    <p className="mt-1 text-[10px] text-orange-300">{alert.deliveryError}</p>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Warnings */}
        {state && state.warnings.length > 0 && (
          <div className="mb-8 rounded-2xl border border-yellow-500/30 bg-yellow-500/10 p-4">
            <div className="mb-2 flex items-center gap-2 text-xs font-bold uppercase text-yellow-300">
              <AlertTriangle className="h-4 w-4" /> Monitoring Warnings
            </div>
            <ul className="space-y-1 text-xs text-yellow-200">
              {state.warnings.map((w, i) => (
                <li key={i}>• {w}</li>
              ))}
            </ul>
          </div>
        )}

        {/* Detection History */}
        <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
          <div className="mb-5 flex items-center justify-between">
            <h2 className="text-xl font-bold">Detection History</h2>
            {state && state.history.length > 0 && (
              <button
                onClick={() => void handleClearHistory()}
                className="text-xs text-zinc-400 hover:text-white"
              >
                Clear History
              </button>
            )}
          </div>

          {!state || state.history.length === 0 ? (
            <div className="py-10 text-center text-sm text-zinc-500">
              <Activity className="mx-auto mb-3 h-8 w-8 text-zinc-700" />
              No scans recorded yet.
            </div>
          ) : (
            <div className="space-y-3">
              {state.history.map((entry) => {
                const badge = badgeForEntry(entry);
                const v2 = entry.report.threatAssessmentV2;
                return (
                  <div
                    key={entry.id}
                    onClick={() =>
                      setSelectedEntry(selectedEntry?.id === entry.id ? null : entry)
                    }
                    className="cursor-pointer rounded-2xl border border-white/10 bg-black/30 p-4 transition hover:border-emerald-500/30"
                  >
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate font-semibold text-white">
                            {entry.report.file.filename}
                          </span>
                          <span className={`rounded border px-2 py-0.5 text-xs ${badge.className}`}>
                            {badge.label}
                          </span>
                          {compactSigBadge(entry.report.signatureAssessment) && (
                            <span
                              className={`rounded border px-2 py-0.5 text-[10px] ${
                                compactSigBadge(entry.report.signatureAssessment)!.className
                              }`}
                            >
                              {compactSigBadge(entry.report.signatureAssessment)!.label}
                            </span>
                          )}
                          <span className="rounded border border-white/10 bg-white/5 px-2 py-0.5 text-[10px] uppercase text-zinc-400">
                            {entry.source}
                          </span>
                        </div>
                        <p className="mt-1 truncate font-mono text-xs text-zinc-500">
                          {v2?.displayClassification || entry.report.assessment}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center gap-4 text-xs">
                        <span className="font-mono font-bold text-zinc-200">
                          Risk: {v2?.riskScore ?? entry.report.pe?.suspiciousScore ?? 0}/100
                        </span>
                        {v2 && (
                          <span className="font-mono capitalize text-zinc-400">
                            Conf: {v2.confidenceLevel || "heuristic"}
                          </span>
                        )}
                        <span className="text-zinc-500">
                          {new Date(entry.scannedAt).toLocaleTimeString()}
                        </span>
                      </div>
                    </div>

                    {selectedEntry?.id === entry.id && v2 && (
                      <div className="mt-4 border-t border-white/10 pt-4 text-xs">
                        <p className="text-zinc-300">{v2.summary}</p>
                        {v2.classificationRationale && (
                          <p className="mt-1 text-zinc-300">
                            <span className="font-semibold text-white">Why: </span>
                            {v2.classificationRationale}
                          </p>
                        )}
                        <p className="mt-1 text-zinc-500">
                          Category: {v2.softwareCategory.replace(/_/g, " ")} • Severity:{" "}
                          {v2.severity} • {v2.confidenceNote}
                        </p>
                        {entry.report.signatureAssessment && (
                          <p className="mt-1 text-zinc-400">
                            <span className="font-semibold text-zinc-200">Signature: </span>
                            {entry.report.signatureAssessment.cryptographicStatus.replace(/_/g, " ")} /{" "}
                            {entry.report.signatureAssessment.trustStatus.replace(/_/g, " ")} •
                            Timestamp:{" "}
                            {entry.report.signatureAssessment.timestampStatus.replace(/_/g, " ")} •
                            Revocation:{" "}
                            {entry.report.signatureAssessment.revocationStatus.replace(/_/g, " ")}
                            {entry.report.signatureAssessment.publisherName
                              ? ` • Publisher: ${entry.report.signatureAssessment.publisherName}`
                              : ""}
                          </p>
                        )}
                        {v2.contradictorySignals && v2.contradictorySignals.length > 0 && (
                          <div className="mt-2 rounded-xl border border-yellow-500/30 bg-yellow-500/10 p-2.5 text-yellow-200">
                            {v2.contradictorySignals.map((sig, i) => (
                              <p key={i}>• {sig}</p>
                            ))}
                          </div>
                        )}
                        {v2.evidence.length > 0 && (
                          <div className="mt-3 space-y-2">
                            {v2.evidence.map((ev) => (
                              <div
                                key={ev.id}
                                className="flex items-start justify-between gap-3 rounded-xl border border-white/5 bg-black/40 p-2.5"
                              >
                                <div>
                                  <span className="font-semibold text-white">{ev.signal}</span>
                                  <span className="ml-2 uppercase text-[10px] text-zinc-500">
                                    ({ev.strength} • {ev.correlatedGroup})
                                  </span>
                                  <p className="mt-0.5 text-zinc-400">{ev.description}</p>
                                </div>
                                <span
                                  className={`shrink-0 font-mono font-bold ${
                                    ev.appliedPoints < 0 ? "text-emerald-400" : "text-red-300"
                                  }`}
                                >
                                  {ev.appliedPoints > 0 ? `+${ev.appliedPoints}` : ev.appliedPoints}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                        <div className="mt-4 flex justify-end">
                          <button
                            type="button"
                            onClick={async (e) => {
                              e.stopPropagation();
                              if (!window.peGuardianDesktop) return;
                              const res = await window.peGuardianDesktop.quarantineFromHistory(
                                entry.id
                              );
                              if (!res.canceled && !res.ok && res.error) {
                                setErrorMessage(res.error);
                              }
                            }}
                            className="rounded-xl border border-yellow-500/30 bg-yellow-500/10 px-3 py-1.5 text-xs font-semibold text-yellow-300 hover:bg-yellow-500/20"
                          >
                            Quarantine File…
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

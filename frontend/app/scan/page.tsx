"use client";

import { useEffect, useState, useCallback, useMemo } from "react";
import Link from "next/link";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  BrainCircuit,
  Check,
  Copy,
  FileCode,
  FileSearch,
  FolderOpen,
  Info,
  Layers,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type {
  AuthenticodeSignatureAssessment,
  DesktopAgentStatus,
  LocalScanAssessment,
  LocalScanReport,
  SelectedScanFileInfo,
} from "@/types/desktop";

function describeSignatureBadge(sig: AuthenticodeSignatureAssessment): {
  label: string;
  className: string;
} {
  if (sig.verificationMethod === "unavailable") {
    return {
      label: "Verification Unavailable",
      className: "border-zinc-500/30 bg-zinc-800/60 text-zinc-300",
    };
  }
  if (!sig.signaturePresent && sig.cryptographicStatus === "not_signed") {
    return {
      label: "Not Embedded-Signed",
      className: "border-zinc-500/30 bg-zinc-800/60 text-zinc-300",
    };
  }
  if (sig.cryptographicStatus === "invalid_or_modified") {
    return {
      label: "Invalid / Modified Signature",
      className: "border-red-500/40 bg-red-500/10 text-red-300",
    };
  }
  if (sig.trustStatus === "revoked") {
    return {
      label: "Revoked Certificate",
      className: "border-red-500/50 bg-red-500/15 text-red-200",
    };
  }
  if (sig.cryptographicStatus === "valid" && sig.trustStatus === "trusted") {
    return {
      label: "Valid & Trusted Signature",
      className: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    };
  }
  if (sig.trustStatus === "expired") {
    return {
      label: "Expired Certificate",
      className: "border-yellow-500/30 bg-yellow-500/10 text-yellow-300",
    };
  }
  if (sig.trustStatus === "untrusted_chain") {
    return {
      label: "Untrusted Certificate Chain",
      className: "border-orange-500/30 bg-orange-500/10 text-orange-300",
    };
  }
  return {
    label: sig.cryptographicStatus === "error" ? "Verification Error" : "Incomplete Verification",
    className: "border-yellow-500/30 bg-yellow-500/10 text-yellow-300",
  };
}

const ASSESSMENT_STYLES: Record<
  LocalScanAssessment,
  { label: string; border: string; bg: string; text: string }
> = {
  no_suspicious_indicators: {
    label: "No Suspicious Indicators Detected",
    border: "border-emerald-500/30",
    bg: "bg-emerald-500/10",
    text: "text-emerald-300",
  },
  suspicious_detected: {
    label: "Suspicious Characteristics Detected",
    border: "border-red-500/40",
    bg: "bg-red-500/10",
    text: "text-red-300",
  },
  analysis_incomplete: {
    label: "Analysis Incomplete",
    border: "border-yellow-500/30",
    bg: "bg-yellow-500/10",
    text: "text-yellow-300",
  },
  unsupported_or_invalid: {
    label: "Unsupported or Invalid File",
    border: "border-orange-500/30",
    bg: "bg-orange-500/10",
    text: "text-orange-300",
  },
};

export default function LocalScanPage() {
  const [isDesktop, setIsDesktop] = useState<boolean | null>(null);
  const [agentStatus, setAgentStatus] = useState<DesktopAgentStatus | null>(null);
  const [selectedFile, setSelectedFile] = useState<SelectedScanFileInfo | null>(null);
  const [scanning, setScanning] = useState(false);
  const [restartingAgent, setRestartingAgent] = useState(false);
  const [report, setReport] = useState<LocalScanReport | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [suspiciousOnlyImports, setSuspiciousOnlyImports] = useState(false);
  const [showCertDetails, setShowCertDetails] = useState(false);
  const [activeTab, setActiveTab] = useState<"overview" | "sections" | "imports" | "indicators" | "ml">(
    "overview"
  );

  const refreshAgentStatus = useCallback(async () => {
    if (typeof window === "undefined" || !window.peGuardianDesktop) return;
    try {
      const status = await window.peGuardianDesktop.getAgentStatus();
      setAgentStatus(status);
    } catch {
      setAgentStatus({
        state: "error",
        message: "Unable to query Local Analysis Agent status.",
        transport: "not-started",
      });
    }
  }, []);

  useEffect(() => {
    const desktopAvailable = typeof window !== "undefined" && Boolean(window.peGuardianDesktop);
    setIsDesktop(desktopAvailable);
    if (desktopAvailable) {
      void refreshAgentStatus();
    }
  }, [refreshAgentStatus]);

  const handleSelectFile = async () => {
    if (!window.peGuardianDesktop) return;
    setErrorMessage(null);
    try {
      const res = await window.peGuardianDesktop.selectScanFile();
      if (res.canceled) return;
      if (res.error || !res.selection) {
        setErrorMessage(res.error || "Unable to select file.");
        return;
      }
      setSelectedFile(res.selection);
      setReport(null);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to open native file dialog.");
    }
  };

  const handleStartScan = async () => {
    if (!window.peGuardianDesktop || !selectedFile) return;
    setErrorMessage(null);
    setReport(null);
    setScanning(true);
    try {
      const result = await window.peGuardianDesktop.startLocalScan(selectedFile.selectionId);
      setReport(result);
      setActiveTab("overview");
      void refreshAgentStatus();
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Local scan failed.");
      void refreshAgentStatus();
    } finally {
      setScanning(false);
    }
  };

  const handleRestartAgent = async () => {
    if (!window.peGuardianDesktop) return;
    setRestartingAgent(true);
    setErrorMessage(null);
    try {
      const status = await window.peGuardianDesktop.restartAgent();
      setAgentStatus(status);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to restart agent.");
    } finally {
      setRestartingAgent(false);
    }
  };

  const handleCopy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // Clipboard may be unavailable
    }
  };

  const filteredImports = useMemo(() => {
    const all = report?.pe?.imports || [];
    return suspiciousOnlyImports ? all.filter((imp) => imp.isSuspicious === 1) : all;
  }, [report, suspiciousOnlyImports]);

  if (isDesktop === null) {
    return (
      <div className="flex min-h-[70vh] items-center justify-center bg-black text-white">
        <Loader2 className="h-8 w-8 animate-spin text-emerald-400" />
      </div>
    );
  }

  if (!isDesktop) {
    return (
      <div className="relative min-h-screen bg-black px-6 py-20 text-white">
        <div className="mx-auto max-w-2xl rounded-3xl border border-white/10 bg-white/5 p-10 text-center backdrop-blur-xl">
          <div className="mx-auto mb-5 inline-flex rounded-2xl border border-emerald-500/20 bg-emerald-500/10 p-4 text-emerald-400">
            <FileSearch className="h-8 w-8" />
          </div>
          <h1 className="text-3xl font-black">Desktop Local Scanner</h1>
          <p className="mt-4 text-zinc-400">
            Direct local PE scanning runs inside the PE Guardian Electron desktop application via
            the isolated Local Analysis Agent. To analyze files in a web browser, use the standard
            upload workflow.
          </p>
          <div className="mt-8 flex justify-center gap-4">
            <Link
              href="/upload"
              className="rounded-xl bg-emerald-500 px-6 py-3 font-semibold text-black transition hover:bg-emerald-400"
            >
              Go to Web Upload
            </Link>
            <Link
              href="/dashboard"
              className="rounded-xl border border-white/10 bg-white/5 px-6 py-3 font-semibold text-white transition hover:bg-white/10"
            >
              Dashboard
            </Link>
          </div>
        </div>
      </div>
    );
  }

  const assessmentMeta = report ? ASSESSMENT_STYLES[report.assessment] : null;

  return (
    <div className="relative min-h-screen overflow-hidden bg-black pb-20 text-white">
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_top,rgba(0,255,170,0.14),transparent_35%)]" />
      <div className="pointer-events-none absolute inset-0 opacity-20">
        <div className="h-full w-full bg-[linear-gradient(to_right,#0f0f0f_1px,transparent_1px),linear-gradient(to_bottom,#0f0f0f_1px,transparent_1px)] bg-[size:4rem_4rem]" />
      </div>

      <div className="relative z-10 mx-auto max-w-7xl px-6 py-12">
        {/* Header & Agent Status */}
        <div className="mb-10 flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-4 py-1.5 text-xs font-semibold text-emerald-400">
              <Terminal className="h-3.5 w-3.5" />
              Local Static PE Engine (Read-Only • No Execution)
            </div>
            <h1 className="text-4xl font-black tracking-tight sm:text-5xl">Local File Scan</h1>
            <p className="mt-3 max-w-2xl text-zinc-400">
              Select a local Windows PE file (.exe, .dll, .sys) to analyze headers, entropy,
              imports, and static indicators locally through the isolated analysis agent. Selected
              files are never executed.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div
              className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2 text-xs font-semibold ${
                agentStatus?.state === "ready"
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : agentStatus?.state === "error"
                  ? "border-red-500/30 bg-red-500/10 text-red-300"
                  : "border-yellow-500/30 bg-yellow-500/10 text-yellow-300"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  agentStatus?.state === "ready"
                    ? "bg-emerald-400"
                    : agentStatus?.state === "error"
                    ? "bg-red-400"
                    : "bg-yellow-400"
                }`}
              />
              Agent: {agentStatus?.state || "unknown"}
            </div>
            <button
              type="button"
              onClick={handleRestartAgent}
              disabled={restartingAgent || scanning}
              className="inline-flex items-center gap-2 rounded-xl border border-white/10 bg-white/5 px-3.5 py-2 text-xs text-zinc-300 transition hover:bg-white/10 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${restartingAgent ? "animate-spin" : ""}`} />
              Restart Agent
            </button>
          </div>
        </div>

        {errorMessage && (
          <div className="mb-6 flex items-start gap-2 rounded-2xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* File Selection & Scan Controls */}
        <div className="mb-8 rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-2xl sm:p-8">
          <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
            <div className="min-w-0 flex-1">
              {selectedFile ? (
                <div className="flex items-start gap-4">
                  <div className="rounded-2xl border border-emerald-500/20 bg-emerald-500/10 p-3 text-emerald-400">
                    <FileSearch className="h-6 w-6" />
                  </div>
                  <div className="min-w-0">
                    <p className="truncate text-lg font-bold text-white">{selectedFile.filename}</p>
                    <p className="mt-1 text-sm text-zinc-400">
                      {(selectedFile.fileSize / 1024).toFixed(2)} KB • {selectedFile.fileType}
                    </p>
                    {selectedFile.warnings.map((w, i) => (
                      <p key={i} className="mt-1 text-xs text-yellow-300">
                        {w}
                      </p>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="flex items-center gap-4 text-zinc-400">
                  <div className="rounded-2xl border border-white/10 bg-black/30 p-3">
                    <FolderOpen className="h-6 w-6" />
                  </div>
                  <div>
                    <p className="text-base font-semibold text-zinc-200">No file selected</p>
                    <p className="text-sm text-zinc-500">
                      Use the native Windows file picker to select a PE file (.exe, .dll, .sys).
                    </p>
                  </div>
                </div>
              )}
            </div>

            <div className="flex shrink-0 flex-wrap gap-3">
              <button
                type="button"
                onClick={handleSelectFile}
                disabled={scanning}
                className="inline-flex items-center gap-2 rounded-2xl border border-white/10 bg-white/5 px-6 py-3 font-semibold text-white transition hover:bg-white/10 disabled:opacity-50"
              >
                <FolderOpen className="h-4 w-4" />
                Select File
              </button>

              <button
                type="button"
                onClick={handleStartScan}
                disabled={!selectedFile || scanning}
                className="inline-flex items-center gap-2 rounded-2xl bg-emerald-500 px-6 py-3 font-semibold text-black transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {scanning ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Scanning Locally...
                  </>
                ) : (
                  <>
                    <FileSearch className="h-4 w-4" />
                    Start Scan
                  </>
                )}
              </button>
            </div>
          </div>

          {scanning && (
            <div className="mt-5 flex items-center gap-3 rounded-2xl border border-emerald-500/20 bg-black/40 p-4 text-sm text-emerald-300">
              <Loader2 className="h-4 w-4 shrink-0 animate-spin" />
              <span>
                Reading file bytes safely, calculating hashes, parsing PE headers, and evaluating
                static indicators inside the Local Analysis Agent...
              </span>
            </div>
          )}
        </div>

        {/* Scan Report */}
        {report && assessmentMeta && (
          <div className="space-y-6">
            {/* Assessment Banner */}
            <div className={`rounded-3xl border p-6 backdrop-blur-xl ${assessmentMeta.border} ${assessmentMeta.bg}`}>
              <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
                <div className="flex items-start gap-4">
                  {report.assessment === "suspicious_detected" ? (
                    <ShieldAlert className={`h-8 w-8 shrink-0 ${assessmentMeta.text}`} />
                  ) : report.assessment === "no_suspicious_indicators" ? (
                    <ShieldCheck className={`h-8 w-8 shrink-0 ${assessmentMeta.text}`} />
                  ) : (
                    <AlertTriangle className={`h-8 w-8 shrink-0 ${assessmentMeta.text}`} />
                  )}
                  <div>
                    <h2 className={`text-2xl font-black ${assessmentMeta.text}`}>
                      {assessmentMeta.label}
                    </h2>
                    <p className="mt-1 text-sm text-zinc-200">{report.assessmentSummary}</p>
                    <p className="mt-2 font-mono text-xs text-zinc-400">
                      Scan ID: {report.scanId} • Started:{" "}
                      {new Date(report.startedAt).toLocaleTimeString()} • Completed:{" "}
                      {new Date(report.completedAt).toLocaleTimeString()}
                    </p>
                  </div>
                </div>

                {report.pe && (
                  <div className="flex shrink-0 flex-col items-center gap-2">
                    <div className="rounded-2xl border border-white/10 bg-black/40 px-6 py-4 text-center">
                      <p className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                        Heuristic Risk Score
                      </p>
                      <p className="mt-1 text-3xl font-black">
                        {report.threatAssessmentV2?.riskScore ?? report.pe.suspiciousScore}
                        <span className="text-base font-semibold text-zinc-400">/100</span>
                      </p>
                      {report.threatAssessmentV2 && (
                        <p className="mt-1 text-[10px] uppercase tracking-wider text-zinc-400">
                          {report.threatAssessmentV2.severity} • Est. conf:{" "}
                          {report.threatAssessmentV2.confidenceLevel || "heuristic"}
                        </p>
                      )}
                    </div>
                    {selectedFile && report.status === "completed" && (
                      <button
                        type="button"
                        onClick={async () => {
                          if (!window.peGuardianDesktop || !selectedFile) return;
                          const res = await window.peGuardianDesktop.quarantineFromSelection(
                            selectedFile.selectionId
                          );
                          if (!res.canceled && !res.ok && res.error) {
                            setErrorMessage(res.error);
                          }
                        }}
                        className="rounded-xl border border-yellow-500/30 bg-yellow-500/10 px-4 py-1.5 text-xs font-semibold text-yellow-300 hover:bg-yellow-500/20"
                      >
                        Quarantine File…
                      </button>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Warnings / Errors */}
            {(report.errors.length > 0 || report.warnings.length > 0) && (
              <div className="grid gap-4 md:grid-cols-2">
                {report.errors.length > 0 && (
                  <div className="rounded-2xl border border-red-500/30 bg-red-500/10 p-4">
                    <p className="mb-2 text-xs font-bold uppercase tracking-wider text-red-300">
                      Analysis Errors ({report.errors.length})
                    </p>
                    <ul className="space-y-1 text-xs text-red-200">
                      {report.errors.map((e, i) => (
                        <li key={i}>• {e}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {report.warnings.length > 0 && (
                  <div className="rounded-2xl border border-yellow-500/30 bg-yellow-500/10 p-4">
                    <p className="mb-2 text-xs font-bold uppercase tracking-wider text-yellow-300">
                      Warnings ({report.warnings.length})
                    </p>
                    <ul className="space-y-1 text-xs text-yellow-200">
                      {report.warnings.map((w, i) => (
                        <li key={i}>• {w}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}

            {/* Tabs */}
            <div className="flex flex-wrap gap-2 border-b border-white/10 pb-4">
              <button
                onClick={() => setActiveTab("overview")}
                className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
                  activeTab === "overview"
                    ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                    : "text-zinc-400 hover:text-white"
                }`}
              >
                <Info className="h-4 w-4" /> Overview & Hashes
              </button>
              <button
                onClick={() => setActiveTab("sections")}
                className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
                  activeTab === "sections"
                    ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                    : "text-zinc-400 hover:text-white"
                }`}
              >
                <Layers className="h-4 w-4" /> Sections ({report.pe?.sections.length || 0})
              </button>
              <button
                onClick={() => setActiveTab("imports")}
                className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
                  activeTab === "imports"
                    ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                    : "text-zinc-400 hover:text-white"
                }`}
              >
                <FileCode className="h-4 w-4" /> Imports ({report.pe?.imports.length || 0})
              </button>
              <button
                onClick={() => setActiveTab("indicators")}
                className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
                  activeTab === "indicators"
                    ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                    : "text-zinc-400 hover:text-white"
                }`}
              >
                <Activity className="h-4 w-4" /> Indicators ({report.indicators.length})
              </button>
              <button
                onClick={() => setActiveTab("ml")}
                className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
                  activeTab === "ml"
                    ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                    : "text-zinc-400 hover:text-white"
                }`}
              >
                <BrainCircuit className="h-4 w-4" /> ML Heuristic Inference
              </button>
            </div>

            {/* Tab: Overview */}
            {activeTab === "overview" && (
              <div className="space-y-6">
                {report.threatAssessmentV2 && (
                  <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
                    <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-lg font-bold">Evidence-Based Assessment (evidence-v2)</h3>
                      <span className="rounded-lg border border-white/10 bg-black/40 px-2.5 py-1 text-xs text-zinc-300">
                        Status: {report.threatAssessmentV2.detectionStatus.replace(/_/g, " ")} •
                        Category: {report.threatAssessmentV2.softwareCategory.replace(/_/g, " ")}
                      </span>
                    </div>

                    <div className="grid gap-3 sm:grid-cols-3">
                      <div className="rounded-2xl border border-white/5 bg-black/30 p-3.5">
                        <p className="text-[11px] uppercase text-zinc-500">Classification</p>
                        <p className="mt-1 text-sm font-semibold text-white">
                          {report.threatAssessmentV2.displayClassification}
                        </p>
                      </div>
                      <div className="rounded-2xl border border-white/5 bg-black/30 p-3.5">
                        <p className="text-[11px] uppercase text-zinc-500">Malware Class</p>
                        <p className="mt-1 text-sm font-semibold text-zinc-200">
                          {report.threatAssessmentV2.malwareClass
                            ? report.threatAssessmentV2.malwareClass.replace(/_/g, " ")
                            : "None assigned"}
                        </p>
                      </div>
                      <div className="rounded-2xl border border-white/5 bg-black/30 p-3.5">
                        <p className="text-[11px] uppercase text-zinc-500">
                          Heuristic Confidence
                        </p>
                        <p className="mt-1 text-sm font-semibold capitalize text-zinc-200">
                          {report.threatAssessmentV2.confidenceLevel || "low"} (not calibrated ML)
                        </p>
                      </div>
                    </div>

                    {report.threatAssessmentV2.classificationRationale && (
                      <p className="mt-4 text-xs text-zinc-300">
                        <span className="font-semibold text-zinc-100">Why this verdict: </span>
                        {report.threatAssessmentV2.classificationRationale}
                      </p>
                    )}

                    <p className="mt-1 text-[11px] text-zinc-500">
                      Risk score (0–100) reflects weighted static evidence, not a probability of
                      malware. {report.threatAssessmentV2.confidenceNote}
                    </p>

                    {report.threatAssessmentV2.contradictorySignals &&
                      report.threatAssessmentV2.contradictorySignals.length > 0 && (
                        <div className="mt-4 rounded-2xl border border-yellow-500/30 bg-yellow-500/10 p-3.5 text-xs text-yellow-200">
                          <p className="font-semibold text-yellow-300">
                            Contradictory / Contextual Signals
                          </p>
                          <ul className="mt-1 space-y-1">
                            {report.threatAssessmentV2.contradictorySignals.map((sig, i) => (
                              <li key={i}>• {sig}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                    {report.threatAssessmentV2.evidence.length > 0 && (
                      <div className="mt-4 space-y-2">
                        <p className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                          Evidence Breakdown ({report.threatAssessmentV2.evidence.length})
                        </p>
                        {report.threatAssessmentV2.evidence.map((ev) => (
                          <div
                            key={ev.id}
                            className="flex items-start justify-between gap-3 rounded-xl border border-white/5 bg-black/30 p-3 text-xs"
                          >
                            <div>
                              <span className="font-semibold text-white">{ev.signal}</span>
                              <span className="ml-2 rounded border border-white/10 bg-white/5 px-1.5 py-0.5 text-[10px] uppercase text-zinc-300">
                                {ev.strength}
                              </span>
                              <span className="ml-2 text-[10px] uppercase text-zinc-500">
                                {ev.correlatedGroup}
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
                  </div>
                )}

                {report.signatureAssessment && (
                  <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
                    <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-lg font-bold">Digital Signature (Authenticode)</h3>
                      <span
                        className={`rounded-lg border px-2.5 py-1 text-xs font-semibold ${
                          describeSignatureBadge(report.signatureAssessment).className
                        }`}
                      >
                        {describeSignatureBadge(report.signatureAssessment).label}
                      </span>
                    </div>

                    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                      <div className="rounded-2xl border border-white/5 bg-black/30 p-3.5">
                        <p className="text-[11px] uppercase text-zinc-500">Integrity</p>
                        <p className="mt-1 text-sm font-semibold capitalize text-white">
                          {report.signatureAssessment.cryptographicStatus.replace(/_/g, " ")}
                        </p>
                      </div>
                      <div className="rounded-2xl border border-white/5 bg-black/30 p-3.5">
                        <p className="text-[11px] uppercase text-zinc-500">Chain Trust</p>
                        <p className="mt-1 text-sm font-semibold capitalize text-zinc-200">
                          {report.signatureAssessment.trustStatus.replace(/_/g, " ")}
                        </p>
                      </div>
                      <div className="rounded-2xl border border-white/5 bg-black/30 p-3.5">
                        <p className="text-[11px] uppercase text-zinc-500">Timestamp</p>
                        <p className="mt-1 text-sm font-semibold capitalize text-zinc-200">
                          {report.signatureAssessment.timestampStatus.replace(/_/g, " ")}
                        </p>
                      </div>
                      <div className="rounded-2xl border border-white/5 bg-black/30 p-3.5">
                        <p className="text-[11px] uppercase text-zinc-500">Revocation (Offline)</p>
                        <p className="mt-1 text-sm font-semibold capitalize text-zinc-200">
                          {report.signatureAssessment.revocationStatus.replace(/_/g, " ")}
                        </p>
                      </div>
                    </div>

                    {report.signatureAssessment.publisherName && (
                      <p className="mt-3 text-sm text-zinc-200">
                        <span className="font-semibold text-white">Publisher: </span>
                        {report.signatureAssessment.publisherName}
                      </p>
                    )}

                    <p className="mt-2 text-xs text-zinc-500">
                      A valid digital signature does not guarantee a file is safe, and an unsigned
                      file is not automatically malicious. Verification runs offline using cached
                      Windows trust data only.
                    </p>

                    {(report.signatureAssessment.warnings.length > 0 ||
                      report.signatureAssessment.verificationErrors.length > 0) && (
                      <div className="mt-3 space-y-1 rounded-2xl border border-yellow-500/20 bg-yellow-500/5 p-3 text-xs text-yellow-200">
                        {report.signatureAssessment.verificationErrors.map((e, i) => (
                          <p key={`err-${i}`}>• Error: {e}</p>
                        ))}
                        {report.signatureAssessment.warnings.map((w, i) => (
                          <p key={`warn-${i}`}>• {w}</p>
                        ))}
                      </div>
                    )}

                    {(report.signatureAssessment.certificateSubject ||
                      report.signatureAssessment.certificateIssuer ||
                      report.signatureAssessment.certificateThumbprint) && (
                      <div className="mt-4">
                        <button
                          type="button"
                          onClick={() => setShowCertDetails((v) => !v)}
                          className="text-xs font-semibold text-emerald-400 hover:underline"
                        >
                          {showCertDetails ? "Hide" : "Show"} Certificate Details
                        </button>
                        {showCertDetails && (
                          <div className="mt-3 grid gap-2 rounded-2xl border border-white/5 bg-black/40 p-4 font-mono text-xs text-zinc-300">
                            <p className="break-all">
                              <span className="text-zinc-500">Subject: </span>
                              {report.signatureAssessment.certificateSubject || "N/A"}
                            </p>
                            <p className="break-all">
                              <span className="text-zinc-500">Issuer: </span>
                              {report.signatureAssessment.certificateIssuer || "N/A"}
                            </p>
                            <p className="break-all">
                              <span className="text-zinc-500">Thumbprint: </span>
                              {report.signatureAssessment.certificateThumbprint || "N/A"}
                            </p>
                            <p>
                              <span className="text-zinc-500">Validity: </span>
                              {report.signatureAssessment.validFrom
                                ? new Date(report.signatureAssessment.validFrom).toLocaleString()
                                : "N/A"}{" "}
                              →{" "}
                              {report.signatureAssessment.validTo
                                ? new Date(report.signatureAssessment.validTo).toLocaleString()
                                : "N/A"}
                            </p>
                            <p>
                              <span className="text-zinc-500">Method: </span>
                              {report.signatureAssessment.verificationMethod}
                            </p>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {report.hashes && (
                  <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
                    <h3 className="mb-4 text-lg font-bold">Cryptographic Hashes</h3>
                    <div className="space-y-3">
                      {(
                        [
                          ["SHA-256 (Primary)", report.hashes.sha256, "sha256"],
                          ["SHA-1", report.hashes.sha1, "sha1"],
                          ["MD5", report.hashes.md5, "md5"],
                        ] as const
                      ).map(([label, value, key]) => (
                        <div
                          key={key}
                          className="flex flex-col gap-2 rounded-2xl border border-white/5 bg-black/30 p-3.5 sm:flex-row sm:items-center sm:justify-between"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-zinc-400">{label}</p>
                            <p className="mt-0.5 break-all font-mono text-xs text-emerald-300">
                              {value}
                            </p>
                          </div>
                          <button
                            type="button"
                            onClick={() => void handleCopy(key, value)}
                            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-white/10 px-3 py-1.5 text-xs text-zinc-300 hover:bg-white/10"
                          >
                            {copiedKey === key ? (
                              <>
                                <Check className="h-3.5 w-3.5 text-emerald-400" /> Copied
                              </>
                            ) : (
                              <>
                                <Copy className="h-3.5 w-3.5" /> Copy
                              </>
                            )}
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
                  <div className="rounded-2xl border border-white/10 bg-white/5 p-4">
                    <p className="text-xs uppercase text-zinc-500">File Type</p>
                    <p className="mt-1 text-sm font-semibold">{report.file.fileType}</p>
                  </div>
                  <div className="rounded-2xl border border-white/10 bg-white/5 p-4">
                    <p className="text-xs uppercase text-zinc-500">File Size</p>
                    <p className="mt-1 text-sm font-semibold">
                      {(report.file.fileSize / 1024).toFixed(2)} KB ({report.file.fileSize} bytes)
                    </p>
                  </div>
                  {report.pe && (
                    <>
                      <div className="rounded-2xl border border-white/10 bg-white/5 p-4">
                        <p className="text-xs uppercase text-zinc-500">Architecture</p>
                        <p className="mt-1 text-sm font-semibold">{report.pe.architecture}</p>
                      </div>
                      <div className="rounded-2xl border border-white/10 bg-white/5 p-4">
                        <p className="text-xs uppercase text-zinc-500">Entropy</p>
                        <p className="mt-1 text-sm font-semibold">
                          {report.pe.entropy} / 8.0 {report.pe.isPacked ? "(Packed?)" : ""}
                        </p>
                      </div>
                      <div className="rounded-2xl border border-white/10 bg-white/5 p-4">
                        <p className="text-xs uppercase text-zinc-500">Machine Type</p>
                        <p className="mt-1 truncate text-sm font-semibold">{report.pe.machineType}</p>
                      </div>
                      <div className="rounded-2xl border border-white/10 bg-white/5 p-4">
                        <p className="text-xs uppercase text-zinc-500">Entry Point / Image Base</p>
                        <p className="mt-1 font-mono text-xs font-semibold">
                          {report.pe.entryPoint} / {report.pe.imageBase}
                        </p>
                      </div>
                      <div className="rounded-2xl border border-white/10 bg-white/5 p-4">
                        <p className="text-xs uppercase text-zinc-500">Subsystem</p>
                        <p className="mt-1 text-sm font-semibold">{report.pe.subsystem}</p>
                      </div>
                      <div className="rounded-2xl border border-white/10 bg-white/5 p-4">
                        <p className="text-xs uppercase text-zinc-500">Compile Timestamp</p>
                        <p className="mt-1 text-sm font-semibold">
                          {report.pe.compileTime
                            ? new Date(report.pe.compileTime).toLocaleString()
                            : "Stripped / Unusual"}
                        </p>
                      </div>
                    </>
                  )}
                </div>
              </div>
            )}

            {/* Tab: Sections */}
            {activeTab === "sections" && (
              <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
                {!report.pe || report.pe.sections.length === 0 ? (
                  <p className="py-8 text-center text-sm text-zinc-500">No PE sections extracted.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-sm">
                      <thead>
                        <tr className="border-b border-white/10 text-xs uppercase text-zinc-400">
                          <th className="pb-3">Name</th>
                          <th className="pb-3">Virtual Size</th>
                          <th className="pb-3">Raw Size</th>
                          <th className="pb-3">Entropy</th>
                          <th className="pb-3">Permissions / Flags</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/5 font-mono">
                        {report.pe.sections.map((sec, idx) => (
                          <tr key={idx} className="hover:bg-white/5">
                            <td className="py-3 font-semibold text-emerald-400">{sec.name}</td>
                            <td className="py-3 text-zinc-300">{sec.virtualSize} B</td>
                            <td className="py-3 text-zinc-300">{sec.rawSize} B</td>
                            <td className="py-3">
                              <span
                                className={`rounded px-2 py-0.5 text-xs ${
                                  sec.entropy > 7.3
                                    ? "bg-red-500/20 text-red-400"
                                    : "bg-zinc-800 text-zinc-300"
                                }`}
                              >
                                {sec.entropy} / 8.0
                              </span>
                            </td>
                            <td className="py-3 text-xs">
                              {sec.isExecutable && sec.isWritable && (
                                <span className="mr-2 rounded border border-red-500/30 bg-red-500/20 px-1.5 py-0.5 text-red-300">
                                  W^X
                                </span>
                              )}
                              <span className="text-zinc-400">{sec.characteristics}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {/* Tab: Imports */}
            {activeTab === "imports" && (
              <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
                <div className="mb-4 flex items-center justify-between">
                  <p className="text-sm text-zinc-400">
                    Showing {filteredImports.length} of {report.pe?.imports.length || 0} imports
                  </p>
                  <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-zinc-300">
                    <input
                      type="checkbox"
                      checked={suspiciousOnlyImports}
                      onChange={(e) => setSuspiciousOnlyImports(e.target.checked)}
                    />
                    Suspicious APIs only
                  </label>
                </div>
                {filteredImports.length === 0 ? (
                  <p className="py-8 text-center text-sm text-zinc-500">
                    No matching API imports found.
                  </p>
                ) : (
                  <div className="max-h-[480px] overflow-y-auto">
                    <table className="w-full text-left text-sm">
                      <thead>
                        <tr className="sticky top-0 border-b border-white/10 bg-black/80 text-xs uppercase text-zinc-400">
                          <th className="pb-3">DLL</th>
                          <th className="pb-3">Function</th>
                          <th className="pb-3">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/5 font-mono">
                        {filteredImports.map((imp, idx) => (
                          <tr key={idx} className="hover:bg-white/5">
                            <td className="py-2.5 text-zinc-400">{imp.dllName}</td>
                            <td className="py-2.5 font-semibold text-zinc-200">
                              {imp.functionName}
                            </td>
                            <td className="py-2.5">
                              {imp.isSuspicious ? (
                                <span className="rounded border border-red-500/30 bg-red-500/20 px-2 py-0.5 text-xs text-red-400">
                                  Flagged
                                </span>
                              ) : (
                                <span className="text-xs text-zinc-500">Standard</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {/* Tab: Indicators */}
            {activeTab === "indicators" && (
              <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
                {report.indicators.length === 0 ? (
                  <p className="py-8 text-center text-sm text-zinc-500">
                    No static suspicious indicators flagged.
                  </p>
                ) : (
                  <div className="space-y-3">
                    {report.indicators.map((ind, idx) => (
                      <div
                        key={idx}
                        className={`flex items-start gap-3 rounded-2xl border p-4 ${
                          ind.severity === "critical"
                            ? "border-red-500/40 bg-red-500/10 text-red-300"
                            : ind.severity === "high"
                            ? "border-orange-500/30 bg-orange-500/10 text-orange-300"
                            : ind.severity === "medium"
                            ? "border-yellow-500/30 bg-yellow-500/10 text-yellow-300"
                            : "border-blue-500/30 bg-blue-500/10 text-blue-300"
                        }`}
                      >
                        <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0" />
                        <div>
                          <span className="mr-2 rounded border border-white/10 bg-black/40 px-2 py-0.5 text-xs font-bold uppercase">
                            {ind.severity}
                          </span>
                          <span className="text-sm">{ind.description}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Tab: ML Heuristic Inference */}
            {activeTab === "ml" && (
              <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
                {!report.mlInference ? (
                  <p className="py-8 text-center text-sm text-zinc-500">
                    ML heuristic inference was unavailable for this file.
                  </p>
                ) : (
                  <div className="space-y-6">
                    <div className="flex items-start gap-2 rounded-2xl border border-yellow-500/20 bg-yellow-500/5 p-4 text-xs text-yellow-200">
                      <Info className="mt-0.5 h-4 w-4 shrink-0 text-yellow-400" />
                      <span>
                        Reuses the project&apos;s existing rule-based engine (
                        <code>{report.mlInference.engineType}</code>). It is{" "}
                        <strong>not</strong> a trained ML model or TreeExplainer SHAP.
                      </span>
                    </div>

                    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-6">
                      {Object.entries(report.mlInference.probabilities).map(([family, prob]) => (
                        <div
                          key={family}
                          className={`rounded-2xl border p-4 text-center ${
                            family === report.mlInference?.predictedFamily
                              ? "border-emerald-500/50 bg-emerald-500/10"
                              : "border-white/5 bg-black/30"
                          }`}
                        >
                          <p className="text-xs font-medium uppercase text-zinc-400">{family}</p>
                          <p className="mt-1 text-xl font-black">
                            {(Number(prob) * 100).toFixed(1)}%
                          </p>
                        </div>
                      ))}
                    </div>

                    <div className="space-y-3">
                      {report.mlInference.attributions.map((attr, idx) => (
                        <div key={idx} className="rounded-2xl border border-white/5 bg-black/30 p-4">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <span className="font-semibold text-white">{attr.label}</span>
                              <span className="ml-2 rounded bg-zinc-800 px-2 py-0.5 font-mono text-xs text-zinc-300">
                                {attr.value}
                              </span>
                            </div>
                            <span
                              className={`font-mono text-sm font-bold ${
                                attr.direction === "malicious" ? "text-red-400" : "text-emerald-400"
                              }`}
                            >
                              {attr.impact > 0 ? `+${attr.impact}` : attr.impact}
                            </span>
                          </div>
                          <p className="mt-1 text-xs text-zinc-400">{attr.description}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

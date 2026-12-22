"use client";

import { useEffect, useState, useMemo } from "react";
import { useRouter } from "next/navigation";
import {
  Terminal,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Zap,
  FileCode,
  Layers,
  Activity,
  ArrowLeft,
  BrainCircuit,
  PieChart,
  Info,
} from "lucide-react";
import axios from "axios";
import api from "@/lib/axios";
import RequireAuth from "@/app/_components/RequireAuth";

interface ImportItem {
  dllName: string;
  functionName: string;
  isSuspicious: number;
}

interface SectionItem {
  name: string;
  virtualSize: number;
  rawSize: number;
  entropy: number;
  characteristics: string;
}

interface IndicatorItem {
  type: string;
  severity: "low" | "medium" | "high" | "critical";
  description: string;
}

interface ShapItem {
  feature: string;
  label: string;
  value: string;
  impact: number;
  direction: "malicious" | "benign";
  description: string;
}

interface Analysis {
  id: number;
  filename: string;
  originalFilename?: string;
  fileSize: number;
  md5: string;
  sha1: string;
  sha256: string;
  entropy: number;
  suspiciousScore: number;
  entryPoint: string;
  imageBase: string;
  machineType: string;
  subsystem: string;
  isPacked: boolean;
  isSuspicious: boolean;
  malwareFamily?: string;
  confidence?: number;
  familyProbabilities?: Record<string, number>;
  shapExplanation?: ShapItem[];
  featureVector?: Record<string, unknown>;
  fromCache?: boolean;
  parserVersion?: string;
  inferenceEngine?: string;
  compileTime?: string | null;
  createdAt?: string;
  imports: ImportItem[];
  sections: SectionItem[];
  indicators: IndicatorItem[];
}

function AnalysisContent({ analysisId }: { analysisId: string }) {
  const router = useRouter();
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [activeTab, setActiveTab] = useState<
    "terminal" | "ml_shap" | "sections" | "imports" | "indicators"
  >("ml_shap");
  const [lines, setLines] = useState<string[]>([]);

  useEffect(() => {
    if (!analysisId || !/^\d+$/.test(analysisId.trim())) {
      setErrorMessage("A valid numeric analysis ID is required.");
      setLoading(false);
      return;
    }

    let active = true;
    const fetchAnalysis = async () => {
      try {
        setErrorMessage(null);
        setLoading(true);
        const res = await api.get(`/analyze/${analysisId.trim()}`);
        if (active) {
          setAnalysis(res.data.analysis);
        }
      } catch (error: unknown) {
        if (!active) return;
        if (axios.isAxiosError(error)) {
          if (error.response?.status === 404) {
            setErrorMessage("Analysis record not found or you do not have permission to view it.");
          } else {
            setErrorMessage(error.response?.data?.message || "Failed to load analysis.");
          }
        } else {
          setErrorMessage("Unexpected error while fetching analysis.");
        }
      } finally {
        if (active) setLoading(false);
      }
    };

    fetchAnalysis();
    return () => {
      active = false;
    };
  }, [analysisId]);

  const terminalLines = useMemo(() => {
    if (!analysis) return [];

    const displayName = analysis.originalFilename || analysis.filename;
    const confidencePct = ((analysis.confidence ?? 0) * 100).toFixed(1);
    const engineLabel = analysis.inferenceEngine || "heuristic-v1";

    return [
      `[BOOT] PE Guardian Static Analyzer (parser ${analysis.parserVersion || "1.0.0"})`,
      `[FILE] Target Binary: ${displayName} (${(analysis.fileSize / 1024).toFixed(1)} KB)`,
      `[HASH] MD5: ${analysis.md5}`,
      `[HASH] SHA-1: ${analysis.sha1}`,
      `[HASH] SHA-256: ${analysis.sha256}`,
      `[HEADER] Architecture: ${analysis.machineType}`,
      `[HEADER] Subsystem: ${analysis.subsystem}`,
      `[HEADER] Entry Point: ${analysis.entryPoint} | Image Base: ${analysis.imageBase}`,
      `[ENTROPY] Overall Shannon Entropy: ${analysis.entropy}/8.0 ${
        analysis.isPacked ? "(PACKED/ENCRYPTED SUSPECTED)" : "(Normal Distribution)"
      }`,
      `[SECTIONS] Discovered ${analysis.sections?.length || 0} PE sections.`,
      `[IMPORTS] Discovered ${analysis.imports?.length || 0} API imports.`,
      `[ENGINE] Extracting feature vector & running [${engineLabel}]...`,
      `[CLASS] Predicted Family -> [${analysis.malwareFamily || "Benign"}] (Score: ${confidencePct}%)`,
      ...(analysis.shapExplanation || []).map(
        (shap) =>
          `  [ATTR] ${shap.label}: ${shap.impact > 0 ? "+" : ""}${shap.impact} (${shap.direction.toUpperCase()})`
      ),
      `[CONCLUSION] Status: ${analysis.isSuspicious ? "SUSPICIOUS INDICATORS DETECTED" : "NO STRONG THREAT SIGNAL"}`,
      analysis.fromCache
        ? "[CACHE] Result served from version-matched SHA-256 cache."
        : "[DONE] Static analysis completed and saved.",
    ];
  }, [analysis]);

  useEffect(() => {
    if (terminalLines.length === 0) return;

    setLines([]);
    let index = 0;
    const timer = setInterval(() => {
      const nextLine = terminalLines[index];
      if (nextLine !== undefined) {
        setLines((prev) => [...prev, nextLine]);
        index++;
      } else {
        clearInterval(timer);
      }
    }, 140);

    return () => clearInterval(timer);
  }, [terminalLines]);

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-black">
        <Loader2 className="h-10 w-10 animate-spin text-emerald-400" />
      </div>
    );
  }

  if (!analysis) {
    return (
      <div className="flex min-h-[75vh] flex-col items-center justify-center gap-4 bg-black px-6 text-center text-white">
        <p className="text-xl text-zinc-400">{errorMessage || "Analysis record not found."}</p>
        <button
          onClick={() => router.push("/dashboard")}
          className="rounded-xl bg-emerald-500 px-6 py-2.5 font-semibold text-black hover:bg-emerald-400"
        >
          Back to Dashboard
        </button>
      </div>
    );
  }

  const displayName = analysis.originalFilename || analysis.filename;
  const predictedFamily = analysis.malwareFamily || "Benign";
  const confidencePercent = Math.round((analysis.confidence ?? 0) * 100);
  const probabilityEntries = analysis.familyProbabilities
    ? Object.entries(analysis.familyProbabilities)
    : [];
  const isHeuristicEngine = (analysis.inferenceEngine || "heuristic-v1").startsWith("heuristic");

  return (
    <div className="relative min-h-screen overflow-hidden bg-black pb-20 text-white">
      {/* Background glow */}
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_top,rgba(0,255,170,0.15),transparent_35%)]" />

      {/* Grid */}
      <div className="pointer-events-none absolute inset-0 opacity-20">
        <div className="h-full w-full bg-[linear-gradient(to_right,#0f0f0f_1px,transparent_1px),linear-gradient(to_bottom,#0f0f0f_1px,transparent_1px)] bg-[size:4rem_4rem]" />
      </div>

      <div className="relative z-10 mx-auto max-w-7xl px-6 py-10">
        {/* Top bar navigation */}
        <div className="mb-8 flex flex-wrap items-center justify-between gap-3">
          <button
            onClick={() => router.push("/dashboard")}
            className="inline-flex items-center gap-2 rounded-xl border border-white/10 bg-white/5 px-4 py-2 text-sm text-zinc-400 transition hover:bg-white/10 hover:text-white"
          >
            <ArrowLeft className="h-4 w-4" />
            Back to Dashboard
          </button>

          <div
            className={`inline-flex items-center gap-2 rounded-full border px-4 py-1.5 text-xs font-semibold ${
              analysis.fromCache
                ? "border-cyan-500/20 bg-cyan-500/10 text-cyan-400"
                : "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
            }`}
          >
            <Zap className="h-3.5 w-3.5" />
            {analysis.fromCache ? "Served from SHA-256 Cache" : "Fresh Static Analysis"}
          </div>
        </div>

        {/* Header Summary */}
        <div className="mb-10 flex flex-col justify-between gap-6 md:flex-row md:items-center">
          <div className="min-w-0">
            <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-4 py-1.5 font-mono text-xs text-emerald-400">
              <BrainCircuit className="h-3.5 w-3.5" />
              {isHeuristicEngine
                ? `Rule-Based Heuristic Engine (${analysis.inferenceEngine || "heuristic-v1"})`
                : `ML Engine (${analysis.inferenceEngine})`}
            </div>

            <h1 className="break-all text-3xl font-black sm:text-5xl">{displayName}</h1>

            <div className="mt-3 space-y-1 break-all font-mono text-xs text-zinc-500">
              <p>SHA-256: {analysis.sha256}</p>
              <p>SHA-1: {analysis.sha1}</p>
              <p>MD5: {analysis.md5}</p>
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap gap-4">
            <div className="flex min-w-[170px] flex-col items-center justify-center rounded-3xl border border-white/10 bg-white/5 px-6 py-5 backdrop-blur-xl">
              <span className="text-xs font-semibold uppercase tracking-wider text-zinc-500">
                Classification
              </span>
              <span
                className={`mt-1 text-2xl font-black ${
                  predictedFamily !== "Benign" ? "text-red-400" : "text-emerald-400"
                }`}
              >
                {predictedFamily}
              </span>
              <span className="mt-1 font-mono text-xs text-zinc-400">
                {confidencePercent}% Score
              </span>
            </div>

            <div
              className={`flex min-w-[170px] flex-col items-center justify-center rounded-3xl border px-8 py-5 backdrop-blur-xl ${
                analysis.suspiciousScore >= 70
                  ? "border-red-500/30 bg-red-500/10 text-red-400"
                  : analysis.suspiciousScore >= 40
                  ? "border-yellow-500/30 bg-yellow-500/10 text-yellow-400"
                  : "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
                {analysis.suspiciousScore >= 40 ? (
                  <ShieldAlert className="h-4 w-4" />
                ) : (
                  <ShieldCheck className="h-4 w-4" />
                )}
                Risk Score
              </div>
              <h2 className="mt-1 text-4xl font-black">{analysis.suspiciousScore}%</h2>
            </div>
          </div>
        </div>

        {/* Quick Stats Grid */}
        <div className="mb-8 grid grid-cols-2 gap-4 md:grid-cols-3 lg:grid-cols-6">
          <div className="rounded-2xl border border-white/10 bg-white/5 p-4 backdrop-blur-xl">
            <p className="text-xs uppercase tracking-wider text-zinc-500">Architecture</p>
            <p className="mt-1 truncate text-sm font-semibold text-zinc-200">
              {analysis.machineType}
            </p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-white/5 p-4 backdrop-blur-xl">
            <p className="text-xs uppercase tracking-wider text-zinc-500">Subsystem</p>
            <p className="mt-1 truncate text-sm font-semibold text-zinc-200">
              {analysis.subsystem}
            </p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-white/5 p-4 backdrop-blur-xl">
            <p className="text-xs uppercase tracking-wider text-zinc-500">File Size</p>
            <p className="mt-1 text-sm font-semibold text-zinc-200">
              {(analysis.fileSize / 1024).toFixed(1)} KB
            </p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-white/5 p-4 backdrop-blur-xl">
            <p className="text-xs uppercase tracking-wider text-zinc-500">Entropy</p>
            <p
              className={`mt-1 text-sm font-semibold ${
                analysis.entropy > 7.0 ? "text-yellow-400" : "text-emerald-400"
              }`}
            >
              {analysis.entropy} / 8.0 {analysis.isPacked ? "(Packed)" : ""}
            </p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-white/5 p-4 backdrop-blur-xl">
            <p className="text-xs uppercase tracking-wider text-zinc-500">Entry Point</p>
            <p className="mt-1 font-mono text-sm font-semibold text-zinc-200">
              {analysis.entryPoint}
            </p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-white/5 p-4 backdrop-blur-xl">
            <p className="text-xs uppercase tracking-wider text-zinc-500">Compile Time</p>
            <p className="mt-1 text-sm font-semibold text-zinc-200">
              {analysis.compileTime
                ? new Date(analysis.compileTime).toLocaleDateString()
                : "Stripped / Invalid"}
            </p>
          </div>
        </div>

        {/* Honest disclosure banner for heuristic-v1 */}
        {isHeuristicEngine && (
          <div className="mb-6 flex items-start gap-2 rounded-2xl border border-yellow-500/20 bg-yellow-500/5 p-4 text-xs text-yellow-200">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-yellow-400" />
            <span>
              <strong>Note:</strong> Family scores and feature attributions below are currently
              generated by deterministic static rules (<code>heuristic-v1</code>), not a trained
              ML model or TreeExplainer SHAP. Trained ML classification is planned for Phase 2.
            </span>
          </div>
        )}

        {/* Tab Navigation */}
        <div className="mb-6 flex flex-wrap gap-2 border-b border-white/10 pb-4">
          <button
            onClick={() => setActiveTab("ml_shap")}
            className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
              activeTab === "ml_shap"
                ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                : "text-zinc-400 hover:text-white"
            }`}
          >
            <BrainCircuit className="h-4 w-4" /> Classification & Attribution
          </button>
          <button
            onClick={() => setActiveTab("terminal")}
            className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
              activeTab === "terminal"
                ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                : "text-zinc-400 hover:text-white"
            }`}
          >
            <Terminal className="h-4 w-4" /> Analysis Log
          </button>
          <button
            onClick={() => setActiveTab("sections")}
            className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
              activeTab === "sections"
                ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                : "text-zinc-400 hover:text-white"
            }`}
          >
            <Layers className="h-4 w-4" /> Section Tables ({analysis.sections?.length || 0})
          </button>
          <button
            onClick={() => setActiveTab("imports")}
            className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
              activeTab === "imports"
                ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                : "text-zinc-400 hover:text-white"
            }`}
          >
            <FileCode className="h-4 w-4" /> API Imports ({analysis.imports?.length || 0})
          </button>
          <button
            onClick={() => setActiveTab("indicators")}
            className={`flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition ${
              activeTab === "indicators"
                ? "border border-emerald-500/30 bg-emerald-500/20 text-emerald-400"
                : "text-zinc-400 hover:text-white"
            }`}
          >
            <Activity className="h-4 w-4" /> Threat Indicators ({analysis.indicators?.length || 0})
          </button>
        </div>

        {/* Tab Content: Classification & Attribution */}
        {activeTab === "ml_shap" && (
          <div className="space-y-8">
            <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
              <div className="mb-4 flex items-center gap-2">
                <PieChart className="h-5 w-5 text-emerald-400" />
                <h2 className="text-xl font-bold">Family Score Distribution</h2>
              </div>
              {probabilityEntries.length === 0 ? (
                <p className="py-6 text-sm text-zinc-500">
                  No family distribution data recorded for this analysis.
                </p>
              ) : (
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-6">
                  {probabilityEntries.map(([family, prob]) => (
                    <div
                      key={family}
                      className={`rounded-2xl border p-4 text-center transition ${
                        family === predictedFamily
                          ? "border-emerald-500/50 bg-emerald-500/10"
                          : "border-white/5 bg-black/30"
                      }`}
                    >
                      <p className="text-xs font-medium uppercase text-zinc-400">{family}</p>
                      <p className="mt-1 text-xl font-black text-white">
                        {((Number(prob) || 0) * 100).toFixed(1)}%
                      </p>
                      <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
                        <div
                          className={`h-full ${
                            family === predictedFamily ? "bg-emerald-400" : "bg-zinc-600"
                          }`}
                          style={{ width: `${Math.min((Number(prob) || 0) * 100, 100)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <BrainCircuit className="h-5 w-5 text-emerald-400" />
                  <h2 className="text-xl font-bold">Feature Attribution Breakdown</h2>
                </div>
                <div className="flex items-center gap-4 text-xs font-semibold">
                  <span className="flex items-center gap-1.5 text-red-400">
                    <span className="h-2.5 w-2.5 rounded-full bg-red-400" /> Malicious Signal (+)
                  </span>
                  <span className="flex items-center gap-1.5 text-emerald-400">
                    <span className="h-2.5 w-2.5 rounded-full bg-emerald-400" /> Benign Signal (-)
                  </span>
                </div>
              </div>

              {!analysis.shapExplanation || analysis.shapExplanation.length === 0 ? (
                <p className="py-6 text-sm text-zinc-500">
                  No feature attributions available for this record.
                </p>
              ) : (
                <div className="mt-6 space-y-4">
                  {analysis.shapExplanation.map((shap, idx) => {
                    const isMalicious = shap.direction === "malicious";
                    const impactPercent = Math.min(Math.abs(shap.impact) * 200, 100);

                    return (
                      <div key={idx} className="rounded-2xl border border-white/5 bg-black/30 p-4">
                        <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
                          <div>
                            <div className="flex flex-wrap items-center gap-2">
                              <h3 className="font-semibold text-white">{shap.label}</h3>
                              <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-xs text-zinc-300">
                                {shap.value}
                              </span>
                            </div>
                            <p className="mt-1 text-xs text-zinc-400">{shap.description}</p>
                          </div>
                          <div className="shrink-0 text-right">
                            <span
                              className={`font-mono text-sm font-bold ${
                                isMalicious ? "text-red-400" : "text-emerald-400"
                              }`}
                            >
                              {shap.impact > 0 ? `+${shap.impact}` : shap.impact}
                            </span>
                          </div>
                        </div>

                        <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-zinc-900">
                          <div
                            className={`h-full rounded-full ${
                              isMalicious ? "bg-red-500" : "bg-emerald-500"
                            }`}
                            style={{ width: `${impactPercent}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Tab Content: Analysis Log */}
        {activeTab === "terminal" && (
          <div className="overflow-hidden rounded-3xl border border-white/10 bg-black/60 shadow-2xl backdrop-blur-2xl">
            <div className="flex items-center gap-2 border-b border-white/10 px-6 py-4">
              <div className="h-3 w-3 rounded-full bg-red-500" />
              <div className="h-3 w-3 rounded-full bg-yellow-500" />
              <div className="h-3 w-3 rounded-full bg-green-500" />
              <div className="ml-4 flex items-center gap-2 font-mono text-sm text-zinc-500">
                <Terminal className="h-4 w-4 text-emerald-400" /> pe_guardian_log
              </div>
            </div>

            <div className="h-[480px] overflow-y-auto p-6 font-mono text-sm leading-relaxed">
              {lines.map((line, index) => (
                <div
                  key={index}
                  className={`mb-2 ${
                    line.includes("SUSPICIOUS INDICATORS") || line.includes("[CRITICAL]")
                      ? "font-semibold text-red-400"
                      : line.includes("CONCLUSION") || line.includes("DONE") || line.includes("CACHE")
                      ? "font-bold text-emerald-400"
                      : line.includes("PACKED") || line.includes("[CLASS]")
                      ? "text-yellow-400"
                      : "text-zinc-300"
                  }`}
                >
                  <span className="mr-2 select-none text-zinc-600">root@guardian:~$</span>
                  {line}
                </div>
              ))}
              <div className="mt-2 flex items-center text-emerald-400">
                <span className="mr-2 select-none text-zinc-600">root@guardian:~$</span>
                <div className="h-4 w-2 animate-pulse bg-emerald-400" />
              </div>
            </div>
          </div>
        )}

        {/* Tab Content: Sections */}
        {activeTab === "sections" && (
          <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-white/10 text-xs uppercase text-zinc-400">
                    <th className="pb-3">Section Name</th>
                    <th className="pb-3">Virtual Size</th>
                    <th className="pb-3">Raw Size</th>
                    <th className="pb-3">Shannon Entropy</th>
                    <th className="pb-3">Characteristics</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5 font-mono">
                  {(analysis.sections || []).map((sec, idx) => (
                    <tr key={idx} className="hover:bg-white/5">
                      <td className="py-3 font-semibold text-emerald-400">{sec.name}</td>
                      <td className="py-3 text-zinc-300">{sec.virtualSize} bytes</td>
                      <td className="py-3 text-zinc-300">{sec.rawSize} bytes</td>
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
                      <td className="py-3 text-xs text-zinc-400">{sec.characteristics}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Tab Content: Imports */}
        {activeTab === "imports" && (
          <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
            <div className="max-h-[500px] overflow-y-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="sticky top-0 border-b border-white/10 bg-black/80 text-xs uppercase text-zinc-400 backdrop-blur">
                    <th className="pb-3">Library (DLL)</th>
                    <th className="pb-3">API Function</th>
                    <th className="pb-3">Risk Assessment</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5 font-mono">
                  {(analysis.imports || []).map((imp, idx) => (
                    <tr key={idx} className="hover:bg-white/5">
                      <td className="py-3 text-zinc-400">{imp.dllName}</td>
                      <td className="py-3 font-semibold text-zinc-200">{imp.functionName}</td>
                      <td className="py-3">
                        {imp.isSuspicious ? (
                          <span className="inline-flex items-center gap-1 rounded border border-red-500/30 bg-red-500/20 px-2.5 py-0.5 text-xs text-red-400">
                            Suspicious API
                          </span>
                        ) : (
                          <span className="text-xs text-zinc-500">Standard API</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Tab Content: Threat Indicators */}
        {activeTab === "indicators" && (
          <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
            {!analysis.indicators || analysis.indicators.length === 0 ? (
              <p className="py-10 text-center text-zinc-500">No threat indicators detected.</p>
            ) : (
              <div className="space-y-3">
                {analysis.indicators.map((ind, idx) => (
                  <div
                    key={idx}
                    className={`flex items-start gap-4 rounded-2xl border p-4 ${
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
                      <span className="mr-2 rounded border border-white/10 bg-black/40 px-2 py-0.5 text-xs font-bold uppercase tracking-wider">
                        {ind.severity}
                      </span>
                      <span className="text-sm font-medium">{ind.description}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export default function AnalysisDetailClient({ analysisId }: { analysisId: string }) {
  return (
    <RequireAuth>
      <AnalysisContent analysisId={analysisId} />
    </RequireAuth>
  );
}

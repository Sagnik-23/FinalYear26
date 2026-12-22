"use client";

import { useEffect, useState, useMemo, useCallback } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  AlertCircle,
  FileSearch,
  Loader2,
  Package,
  ShieldAlert,
  Upload,
  Zap,
} from "lucide-react";
import axios from "axios";
import api from "@/lib/axios";
import RequireAuth from "@/app/_components/RequireAuth";

interface AnalysisSummary {
  id: number;
  filename: string;
  originalFilename?: string;
  sha256: string;
  suspiciousScore: number;
  isSuspicious?: boolean;
  isPacked?: boolean;
  fromCache?: boolean;
  malwareFamily?: string;
  createdAt: string;
}

function DashboardContent() {
  const router = useRouter();
  const [analyses, setAnalyses] = useState<AnalysisSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    try {
      setErrorMessage(null);
      const res = await api.get("/analyze/history", { params: { limit: 100 } });
      setAnalyses(res.data?.analyses || []);
    } catch (error: unknown) {
      if (axios.isAxiosError(error)) {
        setErrorMessage(error.response?.data?.message || "Failed to load dashboard data");
      } else {
        setErrorMessage("Unable to reach the analysis server.");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const stats = useMemo(() => {
    const total = analyses.length;
    const suspicious = analyses.filter((a) => a.isSuspicious || a.suspiciousScore >= 40).length;
    const packed = analyses.filter((a) => a.isPacked).length;
    const cached = analyses.filter((a) => a.fromCache).length;
    return { total, suspicious, packed, cached };
  }, [analyses]);

  return (
    <div className="relative min-h-screen overflow-hidden bg-black text-white">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_top,rgba(0,255,170,0.15),transparent_35%)]" />
      <div className="pointer-events-none absolute inset-0 opacity-20">
        <div className="h-full w-full bg-[linear-gradient(to_right,#0f0f0f_1px,transparent_1px),linear-gradient(to_bottom,#0f0f0f_1px,transparent_1px)] bg-[size:4rem_4rem]" />
      </div>

      <div className="relative z-10 mx-auto max-w-7xl px-6 py-12">
        <div className="mb-10 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-emerald-400">
              Overview
            </p>
            <h1 className="text-4xl font-black tracking-tight sm:text-5xl">
              Analysis Dashboard
            </h1>
            <p className="mt-3 max-w-2xl text-zinc-400">
              Summary of your static PE analysis runs, flagged binaries, and cache hits.
            </p>
          </div>

          <Link
            href="/upload"
            className="inline-flex items-center justify-center gap-2 rounded-2xl bg-emerald-500 px-6 py-3 font-semibold text-black transition hover:bg-emerald-400"
          >
            <Upload className="h-4 w-4" />
            Analyze New File
          </Link>
        </div>

        {errorMessage && (
          <div className="mb-6 flex items-center gap-2 rounded-2xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* KPI Cards */}
        <div className="mb-10 grid grid-cols-2 gap-4 lg:grid-cols-4">
          <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
            <div className="flex items-center justify-between text-zinc-400">
              <span className="text-xs font-semibold uppercase tracking-wider">Total Scans</span>
              <Activity className="h-4 w-4 text-emerald-400" />
            </div>
            <p className="mt-3 text-4xl font-black">{stats.total}</p>
          </div>

          <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
            <div className="flex items-center justify-between text-zinc-400">
              <span className="text-xs font-semibold uppercase tracking-wider">Suspicious</span>
              <ShieldAlert className="h-4 w-4 text-red-400" />
            </div>
            <p className="mt-3 text-4xl font-black text-red-400">{stats.suspicious}</p>
          </div>

          <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
            <div className="flex items-center justify-between text-zinc-400">
              <span className="text-xs font-semibold uppercase tracking-wider">Packed Binaries</span>
              <Package className="h-4 w-4 text-yellow-400" />
            </div>
            <p className="mt-3 text-4xl font-black text-yellow-400">{stats.packed}</p>
          </div>

          <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
            <div className="flex items-center justify-between text-zinc-400">
              <span className="text-xs font-semibold uppercase tracking-wider">Cache Hits</span>
              <Zap className="h-4 w-4 text-emerald-400" />
            </div>
            <p className="mt-3 text-4xl font-black text-emerald-400">{stats.cached}</p>
          </div>
        </div>

        {/* Recent Scans */}
        <div className="rounded-3xl border border-white/10 bg-white/5 p-6 sm:p-8 backdrop-blur-2xl">
          <div className="mb-6 flex items-center justify-between">
            <h2 className="text-2xl font-bold">Recent Analyses</h2>
            <Link href="/upload" className="text-sm text-emerald-400 hover:text-emerald-300">
              View All / Upload →
            </Link>
          </div>

          {loading ? (
            <div className="flex justify-center py-16">
              <Loader2 className="h-9 w-9 animate-spin text-emerald-400" />
            </div>
          ) : analyses.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-3xl border border-dashed border-white/10 bg-black/20 py-16">
              <FileSearch className="mb-4 h-12 w-12 text-zinc-700" />
              <p className="text-lg text-zinc-400">No samples analyzed yet</p>
              <Link
                href="/upload"
                className="mt-5 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-black hover:bg-emerald-400"
              >
                Upload First Sample
              </Link>
            </div>
          ) : (
            <div className="space-y-3">
              {analyses.slice(0, 10).map((item) => (
                <div
                  key={item.id}
                  onClick={() => router.push(`/analysis?id=${item.id}`)}
                  className="group flex cursor-pointer flex-col gap-3 rounded-2xl border border-white/10 bg-black/20 p-5 transition hover:border-emerald-500/30 hover:bg-white/5 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="truncate text-base font-semibold text-white group-hover:text-emerald-400">
                        {item.originalFilename || item.filename}
                      </h3>
                      {item.malwareFamily && (
                        <span
                          className={`rounded border px-2 py-0.5 text-xs ${
                            item.malwareFamily !== "Benign"
                              ? "border-red-500/30 bg-red-500/10 text-red-400"
                              : "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                          }`}
                        >
                          {item.malwareFamily}
                        </span>
                      )}
                      {item.fromCache && (
                        <span className="inline-flex items-center gap-1 rounded border border-cyan-500/20 bg-cyan-500/10 px-2 py-0.5 text-xs text-cyan-400">
                          <Zap className="h-3 w-3" /> Cached
                        </span>
                      )}
                    </div>
                    <p className="mt-1 truncate font-mono text-xs text-zinc-500">
                      SHA-256: {item.sha256}
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-4">
                    <span
                      className={`rounded-xl border px-3.5 py-1.5 text-xs font-semibold ${
                        item.suspiciousScore >= 70
                          ? "border-red-500/20 bg-red-500/10 text-red-400"
                          : item.suspiciousScore >= 40
                          ? "border-yellow-500/20 bg-yellow-500/10 text-yellow-400"
                          : "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                      }`}
                    >
                      Risk: {item.suspiciousScore}%
                    </span>
                    <span className="text-xs text-zinc-500">
                      {new Date(item.createdAt).toLocaleDateString()}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default function DashboardPage() {
  return (
    <RequireAuth>
      <DashboardContent />
    </RequireAuth>
  );
}

"use client";

import { useEffect, useState, useCallback } from "react";
import {
  Upload,
  FileSearch,
  Clock3,
  Loader2,
  Terminal,
  Zap,
  AlertCircle,
  Trash2,
} from "lucide-react";
import axios from "axios";
import { useRouter } from "next/navigation";
import api from "@/lib/axios";
import RequireAuth from "@/app/_components/RequireAuth";

interface Analysis {
  id: number;
  filename: string;
  originalFilename?: string;
  sha256: string;
  suspiciousScore: number;
  malwareFamily?: string;
  fromCache?: boolean;
  createdAt: string;
}

const ALLOWED_EXTENSIONS = [".exe", ".dll", ".sys"];
const MAX_SIZE_BYTES = 20 * 1024 * 1024;

const validateSelectedFile = (candidate: File): string | null => {
  const lowerName = candidate.name.toLowerCase();
  const hasAllowedExt = ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
  if (!hasAllowedExt) {
    return "Only Windows PE files (.exe, .dll, .sys) are allowed.";
  }
  if (candidate.size === 0) {
    return "Selected file is empty.";
  }
  if (candidate.size > MAX_SIZE_BYTES) {
    return "File exceeds the maximum allowed size of 20 MB.";
  }
  return null;
};

function UploadContent() {
  const router = useRouter();
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [deletingId, setDeletingId] = useState<number | null>(null);
  const [history, setHistory] = useState<Analysis[]>([]);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusText, setStatusText] = useState("Analyze File");

  const fetchHistory = useCallback(async () => {
    try {
      const res = await api.get("/analyze/history");
      setHistory(res.data.analyses || []);
    } catch (error: unknown) {
      if (axios.isAxiosError(error)) {
        setErrorMessage(error.response?.data?.message || "Failed to load history.");
      }
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchHistory();
  }, [fetchHistory]);

  const selectFile = (candidate: File | null) => {
    setErrorMessage(null);
    if (!candidate) {
      setFile(null);
      return;
    }
    const validationError = validateSelectedFile(candidate);
    if (validationError) {
      setErrorMessage(validationError);
      setFile(null);
      return;
    }
    setFile(candidate);
  };

  const handleDrop = (e: React.DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragging(false);
    const droppedFile = e.dataTransfer.files?.[0] || null;
    selectFile(droppedFile);
  };

  const handleUpload = async () => {
    if (!file) {
      setErrorMessage("Please select a Windows PE file (.exe, .dll, or .sys).");
      return;
    }

    try {
      setErrorMessage(null);
      setLoading(true);
      setUploadProgress(0);
      setStatusText("Hashing binary & checking Adaptive Memory...");

      const formData = new FormData();
      formData.append("file", file);

      const res = await api.post("/analyze/upload", formData, {
        onUploadProgress: (progressEvent) => {
          if (progressEvent.total) {
            const percent = Math.round((progressEvent.loaded * 100) / progressEvent.total);
            setUploadProgress(percent);
          }
        },
      });

      if (res.data.fromAdaptiveMemory || res.data.fromCache) {
        setStatusText("Match found in SHA-256 cache! Loading report...");
      } else {
        setStatusText("Static analysis & feature extraction completed!");
      }

      setTimeout(() => {
        router.push(`/analysis?id=${res.data.analysisId}`);
      }, 600);
    } catch (error: unknown) {
      if (axios.isAxiosError(error)) {
        setErrorMessage(error.response?.data?.message || "Analysis failed.");
      } else {
        setErrorMessage("An unexpected error occurred during upload.");
      }
      setLoading(false);
      setUploadProgress(0);
      setStatusText("Analyze File");
    }
  };

  const handleDelete = async (e: React.MouseEvent, id: number) => {
    e.stopPropagation();
    if (!window.confirm("Delete this analysis record permanently?")) {
      return;
    }

    try {
      setDeletingId(id);
      setErrorMessage(null);
      await api.delete(`/analyze/${id}`);
      setHistory((prev) => prev.filter((item) => item.id !== id));
    } catch (error: unknown) {
      if (axios.isAxiosError(error)) {
        setErrorMessage(error.response?.data?.message || "Failed to delete analysis.");
      } else {
        setErrorMessage("Failed to delete analysis.");
      }
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="relative min-h-screen overflow-hidden bg-black text-white">
      {/* Background Glow */}
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_top,rgba(0,255,170,0.15),transparent_35%)]" />

      {/* Grid */}
      <div className="pointer-events-none absolute inset-0 opacity-20">
        <div className="h-full w-full bg-[linear-gradient(to_right,#0f0f0f_1px,transparent_1px),linear-gradient(to_bottom,#0f0f0f_1px,transparent_1px)] bg-[size:4rem_4rem]" />
      </div>

      <div className="relative z-10 mx-auto max-w-7xl px-6 py-14">
        {/* Header */}
        <div className="mb-12">
          <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-400">
            <Terminal className="h-4 w-4" />
            Static PE Guardian Engine
          </div>

          <h1 className="text-4xl font-black tracking-tight sm:text-5xl">
            Malware Analysis Upload
          </h1>

          <p className="mt-4 max-w-2xl text-lg leading-8 text-zinc-400">
            Upload Windows PE files (.exe, .dll, .sys) to inspect PE headers, section entropy,
            suspicious Win32 API imports, and leverage SHA-256 caching. Uploaded samples are
            validated strictly as untrusted data and never executed.
          </p>
        </div>

        {errorMessage && (
          <div className="mb-8 flex items-center justify-between gap-3 rounded-2xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
            <div className="flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{errorMessage}</span>
            </div>
            <button
              onClick={() => setErrorMessage(null)}
              className="text-xs text-red-200 hover:text-white"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Layout */}
        <div className="grid gap-8 lg:grid-cols-3">
          {/* Upload Card */}
          <div className="lg:col-span-1">
            <div className="rounded-3xl border border-white/10 bg-white/5 p-8 backdrop-blur-2xl">
              <div className="mb-6 flex items-center gap-4">
                <div className="rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-4">
                  <Upload className="h-7 w-7 text-emerald-400" />
                </div>

                <div>
                  <h2 className="text-2xl font-bold">Upload PE</h2>
                  <p className="text-sm text-zinc-500">.exe, .dll, .sys (max 20 MB)</p>
                </div>
              </div>

              {/* Dropzone */}
              <label
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={handleDrop}
                className={`group flex h-64 cursor-pointer flex-col items-center justify-center rounded-3xl border-2 border-dashed transition duration-300 ${
                  dragging
                    ? "border-emerald-400 bg-emerald-500/10"
                    : "border-white/10 bg-black/20 hover:border-emerald-500/40 hover:bg-emerald-500/5"
                }`}
              >
                <Upload
                  className={`mb-4 h-14 w-14 transition ${
                    dragging
                      ? "scale-110 text-emerald-400"
                      : "text-zinc-600 group-hover:scale-110 group-hover:text-emerald-400"
                  }`}
                />
                <p className="text-center text-lg text-zinc-300">
                  {dragging ? "Drop file to analyze" : "Drag & drop PE file here"}
                </p>
                <p className="mt-2 text-sm text-zinc-500">or click to browse</p>

                <input
                  type="file"
                  accept=".exe,.dll,.sys"
                  className="hidden"
                  onChange={(e) => selectFile(e.target.files?.[0] || null)}
                />
              </label>

              {/* File Info */}
              {file && (
                <div className="mt-5 rounded-2xl border border-white/10 bg-black/30 p-5">
                  <div className="flex items-center gap-3">
                    <FileSearch className="h-6 w-6 shrink-0 text-emerald-400" />
                    <div className="overflow-hidden">
                      <p className="truncate font-medium text-white">{file.name}</p>
                      <p className="mt-1 text-sm text-zinc-500">
                        {(file.size / 1024 / 1024).toFixed(2)} MB
                      </p>
                    </div>
                  </div>
                </div>
              )}

              {/* Upload Progress */}
              {loading && uploadProgress > 0 && uploadProgress < 100 && (
                <div className="mt-4">
                  <div className="mb-1 flex justify-between text-xs text-zinc-400">
                    <span>Uploading sample...</span>
                    <span>{uploadProgress}%</span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
                    <div
                      className="h-full bg-emerald-400 transition-all"
                      style={{ width: `${uploadProgress}%` }}
                    />
                  </div>
                </div>
              )}

              {/* Upload Button */}
              <button
                onClick={handleUpload}
                disabled={loading}
                className="mt-6 flex w-full items-center justify-center gap-3 rounded-2xl bg-emerald-500 py-4 font-semibold text-black transition duration-300 hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {loading ? (
                  <>
                    <Loader2 className="h-5 w-5 animate-spin" />
                    <span className="truncate text-sm">{statusText}</span>
                  </>
                ) : (
                  <>
                    <Terminal className="h-5 w-5" />
                    Analyze File
                  </>
                )}
              </button>

              {/* Mini Terminal */}
              {loading && (
                <div className="mt-6 overflow-hidden rounded-2xl border border-white/10 bg-black/60">
                  <div className="flex items-center gap-2 border-b border-white/10 px-4 py-3">
                    <div className="h-3 w-3 rounded-full bg-red-500" />
                    <div className="h-3 w-3 rounded-full bg-yellow-500" />
                    <div className="h-3 w-3 rounded-full bg-green-500" />
                    <span className="ml-3 text-xs text-zinc-500">pipeline_status</span>
                  </div>

                  <div className="space-y-2 p-4 font-mono text-sm">
                    <p className="text-emerald-400">root@guardian:~$ {statusText}</p>
                    <div className="flex items-center">
                      <span className="mr-2 text-zinc-600">root@guardian:~$</span>
                      <div className="h-4 w-2 animate-pulse bg-emerald-400" />
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* History */}
          <div className="lg:col-span-2">
            <div className="rounded-3xl border border-white/10 bg-white/5 p-8 backdrop-blur-2xl">
              <div className="mb-8 flex items-center justify-between">
                <div>
                  <h2 className="text-3xl font-bold">Analysis History</h2>
                  <p className="mt-2 text-zinc-500">
                    Previously scanned binaries linked to your account
                  </p>
                </div>
                <Clock3 className="h-8 w-8 text-zinc-600" />
              </div>

              {historyLoading ? (
                <div className="flex justify-center py-20">
                  <Loader2 className="h-10 w-10 animate-spin text-emerald-400" />
                </div>
              ) : history.length === 0 ? (
                <div className="flex h-72 flex-col items-center justify-center rounded-3xl border border-dashed border-white/10 bg-black/20">
                  <FileSearch className="mb-5 h-14 w-14 text-zinc-700" />
                  <p className="text-lg text-zinc-400">No analyses found</p>
                  <p className="mt-2 text-sm text-zinc-600">
                    Upload your first executable to begin
                  </p>
                </div>
              ) : (
                <div className="max-h-[580px] space-y-4 overflow-y-auto pr-2">
                  {history.map((item) => (
                    <div
                      key={item.id}
                      onClick={() => router.push(`/analysis?id=${item.id}`)}
                      className="group cursor-pointer rounded-2xl border border-white/10 bg-black/20 p-5 transition duration-300 hover:border-emerald-500/30 hover:bg-white/5"
                    >
                      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="truncate text-lg font-semibold text-white transition group-hover:text-emerald-400">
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
                          <p className="mt-2 break-all font-mono text-xs text-zinc-500">
                            SHA-256: {item.sha256}
                          </p>
                        </div>

                        <div className="flex shrink-0 items-center gap-3">
                          <div
                            className={`rounded-xl border px-4 py-2 text-sm font-semibold ${
                              item.suspiciousScore >= 70
                                ? "border-red-500/20 bg-red-500/10 text-red-400"
                                : item.suspiciousScore >= 40
                                ? "border-yellow-500/20 bg-yellow-500/10 text-yellow-400"
                                : "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                            }`}
                          >
                            Risk: {item.suspiciousScore}%
                          </div>

                          <div className="whitespace-nowrap text-sm text-zinc-500">
                            {new Date(item.createdAt).toLocaleDateString()}
                          </div>

                          <button
                            type="button"
                            disabled={deletingId === item.id}
                            onClick={(e) => handleDelete(e, item.id)}
                            title="Delete analysis"
                            className="rounded-xl border border-white/10 p-2 text-zinc-500 transition hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-400 disabled:opacity-50"
                          >
                            {deletingId === item.id ? (
                              <Loader2 className="h-4 w-4 animate-spin" />
                            ) : (
                              <Trash2 className="h-4 w-4" />
                            )}
                          </button>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function UploadPage() {
  return (
    <RequireAuth>
      <UploadContent />
    </RequireAuth>
  );
}

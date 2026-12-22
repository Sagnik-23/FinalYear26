"use client";

import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  AlertCircle,
  ArchiveRestore,
  Loader2,
  Lock,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import type { QuarantineEntry } from "@/types/desktop";

export default function QuarantinePage() {
  const [isDesktop, setIsDesktop] = useState<boolean | null>(null);
  const [entries, setEntries] = useState<QuarantineEntry[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [message, setMessage] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const loadEntries = useCallback(async () => {
    if (typeof window === "undefined" || !window.peGuardianDesktop) return;
    try {
      const list = await window.peGuardianDesktop.listQuarantine();
      setEntries(list);
    } catch (err) {
      setMessage({
        type: "err",
        text: err instanceof Error ? err.message : "Failed to load quarantine vault.",
      });
    }
  }, []);

  useEffect(() => {
    const desktopAvailable = typeof window !== "undefined" && Boolean(window.peGuardianDesktop);
    setIsDesktop(desktopAvailable);
    if (desktopAvailable) {
      void loadEntries();
    }
  }, [loadEntries]);

  const handleRestore = async (entryId: string) => {
    if (!window.peGuardianDesktop || busyId) return;
    setBusyId(entryId);
    setMessage(null);
    try {
      const res = await window.peGuardianDesktop.restoreQuarantineItem(entryId);
      setEntries(res.entries || []);
      if (res.canceled) return;
      if (res.ok) {
        setMessage({
          type: "ok",
          text: `File restored and hash-verified at: ${res.restoredPath || "destination"}`,
        });
      } else {
        setMessage({ type: "err", text: res.error || "Restoration failed." });
      }
    } catch (err) {
      setMessage({
        type: "err",
        text: err instanceof Error ? err.message : "Restoration failed unexpectedly.",
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (entryId: string) => {
    if (!window.peGuardianDesktop || busyId) return;
    setBusyId(entryId);
    setMessage(null);
    try {
      const res = await window.peGuardianDesktop.deleteQuarantineItem(entryId);
      setEntries(res.entries || []);
      if (res.canceled) return;
      if (res.ok) {
        setMessage({ type: "ok", text: "Quarantined file permanently deleted." });
      } else {
        setMessage({ type: "err", text: res.error || "Permanent deletion failed." });
      }
    } catch (err) {
      setMessage({
        type: "err",
        text: err instanceof Error ? err.message : "Permanent deletion failed unexpectedly.",
      });
    } finally {
      setBusyId(null);
    }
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
          <Lock className="mx-auto mb-5 h-10 w-10 text-emerald-400" />
          <h1 className="text-3xl font-black">Desktop Quarantine Vault</h1>
          <p className="mt-4 text-zinc-400">
            Reversible local quarantine is available inside the PE Guardian Electron desktop
            application.
          </p>
          <Link
            href="/dashboard"
            className="mt-8 inline-block rounded-xl bg-emerald-500 px-6 py-3 font-semibold text-black hover:bg-emerald-400"
          >
            Back to Dashboard
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="relative min-h-screen overflow-hidden bg-black pb-20 text-white">
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_top,rgba(0,255,170,0.12),transparent_35%)]" />
      <div className="relative z-10 mx-auto max-w-7xl px-6 py-12">
        <div className="mb-8 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-emerald-400">
              User-Controlled Vault
            </p>
            <h1 className="text-4xl font-black sm:text-5xl">Quarantine Vault</h1>
            <p className="mt-2 max-w-2xl text-sm text-zinc-400">
              Files placed here are only moved after your explicit confirmation. Nothing is ever
              quarantined, deleted, executed, or overwritten automatically.
            </p>
          </div>
          <Link
            href="/monitoring"
            className="rounded-xl border border-white/10 bg-white/5 px-4 py-2.5 text-sm text-zinc-200 hover:bg-white/10"
          >
            ← Protection Dashboard
          </Link>
        </div>

        {message && (
          <div
            className={`mb-6 flex items-center gap-2 rounded-2xl border p-4 text-sm ${
              message.type === "ok"
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                : "border-red-500/30 bg-red-500/10 text-red-300"
            }`}
          >
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{message.text}</span>
          </div>
        )}

        <div className="rounded-3xl border border-white/10 bg-white/5 p-6 backdrop-blur-xl">
          {entries.length === 0 ? (
            <div className="py-16 text-center text-zinc-500">
              <ShieldAlert className="mx-auto mb-3 h-10 w-10 text-zinc-700" />
              <p className="text-base">No quarantined items.</p>
              <p className="mt-1 text-xs">
                Use the Quarantine button on a completed scan report or monitoring entry.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              {entries.map((entry) => (
                <div
                  key={entry.id}
                  className="rounded-2xl border border-white/10 bg-black/30 p-5"
                >
                  <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="truncate text-lg font-bold text-white">
                          {entry.originalFilename}
                        </h3>
                        <span
                          className={`rounded border px-2 py-0.5 text-xs uppercase ${
                            entry.status === "quarantined"
                              ? "border-yellow-500/30 bg-yellow-500/10 text-yellow-300"
                              : entry.status === "restoring"
                              ? "border-orange-500/30 bg-orange-500/10 text-orange-300"
                              : entry.status === "restored"
                              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                              : "border-zinc-600/40 bg-zinc-800/60 text-zinc-400"
                          }`}
                        >
                          {entry.status === "restoring" ? "awaiting recovery" : entry.status}
                        </span>
                      </div>
                      <p className="mt-1 break-all font-mono text-xs text-zinc-500">
                        Original: {entry.originalPath}
                      </p>
                      <p className="mt-1 break-all font-mono text-xs text-zinc-500">
                        SHA-256: {entry.sha256}
                      </p>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setSelectedId(selectedId === entry.id ? null : entry.id)}
                        className="rounded-xl border border-white/10 bg-white/5 px-3 py-2 text-xs text-zinc-200 hover:bg-white/10"
                      >
                        {selectedId === entry.id ? "Hide Details" : "View Details"}
                      </button>

                      {(entry.status === "quarantined" || entry.status === "restoring") && (
                        <>
                          <button
                            type="button"
                            disabled={busyId === entry.id}
                            onClick={() => void handleRestore(entry.id)}
                            className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            {busyId === entry.id ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <ArchiveRestore className="h-3.5 w-3.5" />
                            )}
                            Restore
                          </button>
                          <button
                            type="button"
                            disabled={busyId === entry.id}
                            onClick={() => void handleDelete(entry.id)}
                            className="inline-flex items-center gap-1.5 rounded-xl border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs font-semibold text-red-300 hover:bg-red-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <Trash2 className="h-3.5 w-3.5" /> Delete Permanently
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {selectedId === entry.id && (
                    <div className="mt-4 space-y-2 border-t border-white/10 pt-4 text-xs text-zinc-300">
                      <p>
                        <strong>Quarantined at:</strong>{" "}
                        {new Date(entry.quarantinedAt).toLocaleString()}
                      </p>
                      <p>
                        <strong>Classification at quarantine:</strong> {entry.classification} (Risk:{" "}
                        {entry.riskScore}/100)
                      </p>
                      <p>
                        <strong>File size:</strong> {entry.fileSize} bytes
                      </p>
                      {entry.restoredAt && (
                        <p className="text-emerald-300">
                          <strong>Restored:</strong> {new Date(entry.restoredAt).toLocaleString()}{" "}
                          → {entry.restoredToPath}
                        </p>
                      )}
                      {entry.deletedAt && (
                        <p className="text-zinc-400">
                          <strong>Permanently deleted:</strong>{" "}
                          {new Date(entry.deletedAt).toLocaleString()}
                        </p>
                      )}
                      {entry.evidenceSummary.length > 0 && (
                        <div>
                          <strong>Evidence signals:</strong>
                          <ul className="mt-1 space-y-1 text-zinc-400">
                            {entry.evidenceSummary.map((s, i) => (
                              <li key={i}>• {s}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {entry.lastError && (
                        <p className="text-red-300">
                          <strong>Last error:</strong> {entry.lastError}
                        </p>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

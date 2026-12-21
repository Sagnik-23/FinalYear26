"use client";

import { useEffect } from "react";
import { ShieldAlert } from "lucide-react";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("Application error boundary triggered:", error);
  }, [error]);

  return (
    <div className="flex min-h-[75vh] flex-col items-center justify-center bg-black px-6 text-center text-white">
      <div className="mb-6 rounded-2xl border border-red-500/30 bg-red-500/10 p-4 text-red-400">
        <ShieldAlert className="h-10 w-10" />
      </div>
      <h1 className="text-3xl font-black">Something went wrong</h1>
      <p className="mt-3 max-w-md text-zinc-400">
        An unexpected error occurred while rendering this page.
      </p>
      <button
        onClick={reset}
        className="mt-8 rounded-xl bg-emerald-500 px-6 py-3 font-semibold text-black transition hover:bg-emerald-400"
      >
        Try Again
      </button>
    </div>
  );
}

import Link from "next/link";
import { ShieldAlert } from "lucide-react";

export default function NotFound() {
  return (
    <div className="flex min-h-[75vh] flex-col items-center justify-center bg-black px-6 text-center text-white">
      <div className="mb-6 rounded-2xl border border-emerald-500/20 bg-emerald-500/10 p-4 text-emerald-400">
        <ShieldAlert className="h-10 w-10" />
      </div>
      <h1 className="text-4xl font-black">404 — Page Not Found</h1>
      <p className="mt-3 max-w-md text-zinc-400">
        The route you requested does not exist or may have moved.
      </p>
      <div className="mt-8 flex gap-4">
        <Link
          href="/dashboard"
          className="rounded-xl bg-emerald-500 px-6 py-3 font-semibold text-black transition hover:bg-emerald-400"
        >
          Go to Dashboard
        </Link>
        <Link
          href="/"
          className="rounded-xl border border-white/10 bg-white/5 px-6 py-3 font-semibold text-white transition hover:bg-white/10"
        >
          Home
        </Link>
      </div>
    </div>
  );
}

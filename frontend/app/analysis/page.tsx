"use client";

import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { Loader2 } from "lucide-react";
import AnalysisDetailClient from "./_components/AnalysisDetailClient";

function AnalysisQueryLoader() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") || "";
  return <AnalysisDetailClient analysisId={id} />;
}

export default function AnalysisQueryPage() {
  return (
    <Suspense
      fallback={
        <div className="flex min-h-screen items-center justify-center bg-black">
          <Loader2 className="h-10 w-10 animate-spin text-emerald-400" />
        </div>
      }
    >
      <AnalysisQueryLoader />
    </Suspense>
  );
}

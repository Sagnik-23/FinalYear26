import AnalysisDetailClient from "../_components/AnalysisDetailClient";

/**
 * Placeholder param allows Next.js `output: "export"` (desktop build) to succeed
 * while preserving dynamic `/analysis/[id]` routes in standard web server mode.
 */
export function generateStaticParams() {
  return [{ id: "0" }];
}

export default async function AnalysisByIdPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <AnalysisDetailClient analysisId={id} />;
}

/**
 * Remove internal server fields (such as filePath) and normalize nullable values
 * before returning analysis records to API clients.
 */
export const sanitizeAnalysisRecord = (record) => {
  if (!record) return null;

  const { filePath, ...safeFields } = record;
  void filePath;

  return {
    ...safeFields,
    originalFilename: safeFields.originalFilename || safeFields.filename,
    malwareFamily: safeFields.malwareFamily || "Benign",
    confidence: typeof safeFields.confidence === "number" ? safeFields.confidence : 0,
    fromCache: Boolean(safeFields.fromCache),
    parserVersion: safeFields.parserVersion || "1.0.0",
    inferenceEngine: safeFields.inferenceEngine || "heuristic-v1",
  };
};

export const chunkArray = (items, chunkSize = 250) => {
  if (!Array.isArray(items) || items.length === 0) return [];
  const chunks = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    chunks.push(items.slice(i, i + chunkSize));
  }
  return chunks;
};

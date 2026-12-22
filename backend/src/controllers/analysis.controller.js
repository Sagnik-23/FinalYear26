import fs from "fs";
import { and, desc, eq, ilike, or, sql } from "drizzle-orm";
import { db } from "../db/index.js";
import { env } from "../config/env.js";
import { analysesTable } from "../db/schema/analyses.schema.js";
import { sectionsTable } from "../db/schema/sections.schema.js";
import { importsTable } from "../db/schema/imports.schema.js";
import { suspiciousIndicatorsTable } from "../db/schema/suspiciousIndicator.schema.js";
import { analyzePEBuffer, computeBufferHashes } from "../services/peAnalyser.service.js";
import {
  extractFeatureVector,
  classifyAndExplain,
  INFERENCE_ENGINE,
} from "../services/mlInference.service.js";
import { PARSER_VERSION, validatePEBuffer } from "../utils/peParser.js";
import { safeRemoveQuarantineFile } from "../middleware/upload.middleware.js";
import { parsePositiveId, parsePagination, sanitizeFilename } from "../utils/validation.js";
import { chunkArray, sanitizeAnalysisRecord } from "../utils/serializers.js";
import { logger } from "../utils/logger.js";

/**
 * Bulk-insert child analysis records in bounded chunks to avoid N+1 round-trips
 * against Neon's HTTP driver and prevent exceeding PostgreSQL parameter limits.
 */
const insertChildRecords = async (analysisId, { sections = [], imports = [], indicators = [] }) => {
  if (sections.length > 0) {
    const sectionRows = sections.map((section) => ({
      analysisId,
      name: String(section.name || ".unknown").slice(0, 100),
      virtualSize: Number.isFinite(Number(section.virtualSize)) ? Number(section.virtualSize) : 0,
      rawSize: Number.isFinite(Number(section.rawSize)) ? Number(section.rawSize) : 0,
      entropy: Number.isFinite(Number(section.entropy)) ? Number(section.entropy) : 0,
      characteristics: String(section.characteristics || "NONE").slice(0, 500),
    }));

    for (const chunk of chunkArray(sectionRows, 100)) {
      await db.insert(sectionsTable).values(chunk);
    }
  }

  if (imports.length > 0) {
    const importRows = imports.map((imp) => ({
      analysisId,
      dllName: String(imp.dllName || "Unknown.dll").slice(0, 255),
      functionName: String(imp.functionName || "Unknown").slice(0, 255),
      isSuspicious: imp.isSuspicious ? 1 : 0,
    }));

    for (const chunk of chunkArray(importRows, 250)) {
      await db.insert(importsTable).values(chunk);
    }
  }

  if (indicators.length > 0) {
    const indicatorRows = indicators.map((indicator) => ({
      analysisId,
      type: String(indicator.type || "unknown").slice(0, 255),
      severity: String(indicator.severity || "low").slice(0, 50),
      description: String(indicator.description || ""),
    }));

    for (const chunk of chunkArray(indicatorRows, 100)) {
      await db.insert(suspiciousIndicatorsTable).values(chunk);
    }
  }
};

/*
|--------------------------------------------------------------------------
| Upload & Analyze with SHA-256 Adaptive Memory + Static PE Pipeline
|--------------------------------------------------------------------------
*/
export const analyzePEFile = async (req, res) => {
  const tempFilePath = req.file?.path;
  let createdAnalysisId = null;

  try {
    if (!req.file || !tempFilePath) {
      return res.status(400).json({
        success: false,
        message: "No file uploaded",
      });
    }

    // Read uploaded binary once asynchronously
    const fileBuffer = await fs.promises.readFile(tempFilePath);

    // Enforce magic-byte / header validation (do not trust extension or MIME type alone)
    const peValidation = validatePEBuffer(fileBuffer);
    if (!peValidation.valid) {
      return res.status(400).json({
        success: false,
        message: `Invalid Windows PE file: ${peValidation.reason}`,
      });
    }

    const hashes = computeBufferHashes(fileBuffer);
    const { sha256 } = hashes;
    const safeOriginalFilename = sanitizeFilename(req.file.originalname, "sample.exe");
    const storedPathValue = env.keepUploadedSamples ? tempFilePath : "[purged-after-analysis]";

    /*
    |--------------------------------------------------------------------------
    | 1. Adaptive Memory Check (Version-Matched SHA-256 Cache Hit)
    |--------------------------------------------------------------------------
    */
    const existingAnalyses = await db
      .select()
      .from(analysesTable)
      .where(
        and(
          eq(analysesTable.sha256, sha256),
          eq(analysesTable.parserVersion, PARSER_VERSION),
          eq(analysesTable.inferenceEngine, INFERENCE_ENGINE)
        )
      )
      .orderBy(desc(analysesTable.createdAt))
      .limit(1);

    if (existingAnalyses.length > 0) {
      const match = existingAnalyses[0];
      const [sections, imports, indicators] = await Promise.all([
        db.select().from(sectionsTable).where(eq(sectionsTable.analysisId, match.id)),
        db.select().from(importsTable).where(eq(importsTable.analysisId, match.id)),
        db.select().from(suspiciousIndicatorsTable).where(eq(suspiciousIndicatorsTable.analysisId, match.id)),
      ]);

      const [userScan] = await db
        .insert(analysesTable)
        .values({
          userId: req.user.id,
          filename: req.file.filename,
          originalFilename: safeOriginalFilename,
          filePath: storedPathValue,
          fileSize: req.file.size,
          md5: match.md5,
          sha1: match.sha1,
          sha256: match.sha256,
          compileTime: match.compileTime,
          entryPoint: match.entryPoint,
          imageBase: match.imageBase,
          subsystem: match.subsystem,
          machineType: match.machineType,
          numberOfSections: match.numberOfSections,
          entropy: match.entropy,
          isPacked: match.isPacked,
          isSuspicious: match.isSuspicious,
          suspiciousScore: match.suspiciousScore,
          malwareFamily: match.malwareFamily || "Benign",
          confidence: typeof match.confidence === "number" ? match.confidence : 0,
          familyProbabilities: match.familyProbabilities,
          shapExplanation: match.shapExplanation,
          featureVector: match.featureVector,
          fromCache: true,
          parserVersion: match.parserVersion || PARSER_VERSION,
          inferenceEngine: match.inferenceEngine || INFERENCE_ENGINE,
          analysisStatus: "completed",
        })
        .returning();

      createdAnalysisId = userScan.id;

      await insertChildRecords(createdAnalysisId, { sections, imports, indicators });

      const sanitized = sanitizeAnalysisRecord(userScan);

      return res.status(200).json({
        success: true,
        analysisId: createdAnalysisId,
        fromAdaptiveMemory: true,
        fromCache: true,
        originalFilename: sanitized.originalFilename,
        md5: sanitized.md5,
        sha1: sanitized.sha1,
        sha256: sanitized.sha256,
        entropy: sanitized.entropy,
        suspiciousScore: sanitized.suspiciousScore,
        isPacked: sanitized.isPacked,
        isSuspicious: sanitized.isSuspicious,
        malwareFamily: sanitized.malwareFamily,
        confidence: sanitized.confidence,
        familyProbabilities: sanitized.familyProbabilities,
        shapExplanation: sanitized.shapExplanation,
        featureVector: sanitized.featureVector,
        parserVersion: sanitized.parserVersion,
        inferenceEngine: sanitized.inferenceEngine,
        isTrainedModel: false,
        explainabilityMethod: "rule-based-attribution",
        compileTime: sanitized.compileTime,
        entryPoint: sanitized.entryPoint,
        imageBase: sanitized.imageBase,
        subsystem: sanitized.subsystem,
        machineType: sanitized.machineType,
        sections,
        imports,
        indicators,
      });
    }

    /*
    |--------------------------------------------------------------------------
    | 2. Deep Static PE Analysis & Feature Extraction
    |--------------------------------------------------------------------------
    */
    const result = analyzePEBuffer(fileBuffer, hashes);
    const featureVector = extractFeatureVector(result, req.file.size);
    const mlResults = classifyAndExplain(featureVector);

    const isSuspicious = mlResults.predictedFamily !== "Benign" || result.isSuspicious;
    const suspiciousScore =
      mlResults.predictedFamily !== "Benign"
        ? Math.max(result.suspiciousScore, Math.round(mlResults.confidence * 100))
        : result.suspiciousScore;

    const [analysis] = await db
      .insert(analysesTable)
      .values({
        userId: req.user.id,
        filename: req.file.filename,
        originalFilename: safeOriginalFilename,
        filePath: storedPathValue,
        fileSize: req.file.size,
        md5: result.md5,
        sha1: result.sha1,
        sha256: result.sha256,
        compileTime: result.compileTime,
        entryPoint: result.entryPoint,
        imageBase: result.imageBase,
        subsystem: result.subsystem,
        machineType: result.machineType,
        numberOfSections: result.sections.length,
        entropy: result.entropy,
        isPacked: result.isPacked,
        isSuspicious,
        suspiciousScore,
        malwareFamily: mlResults.predictedFamily,
        confidence: mlResults.confidence,
        familyProbabilities: mlResults.probabilities,
        shapExplanation: mlResults.shapContributions,
        featureVector,
        fromCache: false,
        parserVersion: PARSER_VERSION,
        inferenceEngine: INFERENCE_ENGINE,
        analysisStatus: "completed",
      })
      .returning();

    createdAnalysisId = analysis.id;

    await insertChildRecords(createdAnalysisId, {
      sections: result.sections,
      imports: result.imports,
      indicators: result.indicators,
    });

    return res.status(200).json({
      success: true,
      analysisId: createdAnalysisId,
      fromAdaptiveMemory: false,
      fromCache: false,
      originalFilename: safeOriginalFilename,
      malwareFamily: mlResults.predictedFamily,
      confidence: mlResults.confidence,
      familyProbabilities: mlResults.probabilities,
      shapExplanation: mlResults.shapContributions,
      featureVector,
      parserVersion: PARSER_VERSION,
      inferenceEngine: mlResults.engineType,
      isTrainedModel: mlResults.isTrainedModel,
      explainabilityMethod: mlResults.explainabilityMethod,
      ...result,
      isSuspicious,
      suspiciousScore,
    });
  } catch (error) {
    // Compensating rollback if parent row succeeded before child bulk insert failed
    // (neon-http driver does not support interactive multi-statement transactions)
    if (createdAnalysisId !== null) {
      try {
        await db.delete(analysesTable).where(eq(analysesTable.id, createdAnalysisId));
      } catch (rollbackError) {
        logger.error("Failed to rollback partial analysis record", {
          analysisId: createdAnalysisId,
          error: rollbackError?.message,
        });
      }
    }

    logger.error("Analysis pipeline failed", error);
    return res.status(500).json({
      success: false,
      message: "Analysis failed",
    });
  } finally {
    if (tempFilePath && !env.keepUploadedSamples) {
      try {
        await safeRemoveQuarantineFile(tempFilePath);
      } catch (cleanupError) {
        logger.warn("Failed to remove temporary quarantine sample", {
          error: cleanupError?.message,
        });
      }
    }
  }
};

/*
|--------------------------------------------------------------------------
| Get Authenticated User History (Paginated + Searchable)
|--------------------------------------------------------------------------
*/
export const getHistory = async (req, res) => {
  try {
    const { page, limit, offset, search } = parsePagination(req.query);

    const conditions = [eq(analysesTable.userId, req.user.id)];
    if (search) {
      const pattern = `%${search}%`;
      conditions.push(
        or(
          ilike(analysesTable.originalFilename, pattern),
          ilike(analysesTable.sha256, pattern),
          ilike(analysesTable.malwareFamily, pattern)
        )
      );
    }

    const whereClause = conditions.length === 1 ? conditions[0] : and(...conditions);

    const [analyses, countRows] = await Promise.all([
      db
        .select()
        .from(analysesTable)
        .where(whereClause)
        .orderBy(desc(analysesTable.createdAt))
        .limit(limit)
        .offset(offset),
      db
        .select({ count: sql`count(*)::int` })
        .from(analysesTable)
        .where(whereClause),
    ]);

    const total = countRows[0]?.count ?? analyses.length;

    return res.status(200).json({
      success: true,
      analyses: analyses.map(sanitizeAnalysisRecord),
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.max(Math.ceil(total / limit), 1),
      },
    });
  } catch (error) {
    logger.error("Failed to fetch history", error);
    return res.status(500).json({
      success: false,
      message: "Failed to fetch history",
    });
  }
};

/*
|--------------------------------------------------------------------------
| Get Single Analysis (Ownership Enforced — Prevents IDOR)
|--------------------------------------------------------------------------
*/
export const getAnalysisById = async (req, res) => {
  try {
    const analysisId = parsePositiveId(req.params.id);
    if (analysisId === null) {
      return res.status(400).json({
        success: false,
        message: "Invalid analysis ID",
      });
    }

    const [analysis] = await db
      .select()
      .from(analysesTable)
      .where(
        and(
          eq(analysesTable.id, analysisId),
          eq(analysesTable.userId, req.user.id)
        )
      )
      .limit(1);

    if (!analysis) {
      return res.status(404).json({
        success: false,
        message: "Analysis not found",
      });
    }

    const [sections, imports, indicators] = await Promise.all([
      db.select().from(sectionsTable).where(eq(sectionsTable.analysisId, analysisId)),
      db.select().from(importsTable).where(eq(importsTable.analysisId, analysisId)),
      db.select().from(suspiciousIndicatorsTable).where(eq(suspiciousIndicatorsTable.analysisId, analysisId)),
    ]);

    return res.status(200).json({
      success: true,
      analysis: {
        ...sanitizeAnalysisRecord(analysis),
        sections,
        imports,
        indicators,
      },
    });
  } catch (error) {
    logger.error("Failed to fetch analysis", error);
    return res.status(500).json({
      success: false,
      message: "Failed to fetch analysis",
    });
  }
};

/*
|--------------------------------------------------------------------------
| Delete Analysis (Ownership Enforced)
|--------------------------------------------------------------------------
*/
export const deleteAnalysisById = async (req, res) => {
  try {
    const analysisId = parsePositiveId(req.params.id);
    if (analysisId === null) {
      return res.status(400).json({
        success: false,
        message: "Invalid analysis ID",
      });
    }

    const [deleted] = await db
      .delete(analysesTable)
      .where(
        and(
          eq(analysesTable.id, analysisId),
          eq(analysesTable.userId, req.user.id)
        )
      )
      .returning({
        id: analysesTable.id,
        filePath: analysesTable.filePath,
      });

    if (!deleted) {
      return res.status(404).json({
        success: false,
        message: "Analysis not found",
      });
    }

    if (deleted.filePath) {
      await safeRemoveQuarantineFile(deleted.filePath);
    }

    return res.status(200).json({
      success: true,
      message: "Analysis deleted successfully",
      deletedId: deleted.id,
    });
  } catch (error) {
    logger.error("Failed to delete analysis", error);
    return res.status(500).json({
      success: false,
      message: "Failed to delete analysis",
    });
  }
};

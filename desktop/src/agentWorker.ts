import crypto from "crypto";
import fs from "fs";
import path from "path";
import { pathToFileURL } from "url";
import { ThreatAssessmentV2, evaluateThreatEvidence } from "./threatScoring";
import {
  AuthenticodeSignatureAssessment,
  inspectAuthenticodeSignature,
} from "./signatureInspector";

/**
 * Local Static PE Analysis Agent Worker
 *
 * Runs inside an isolated Electron utilityProcess (or standalone Node child in tests).
 * - Zero database credentials, zero JWT secret, zero Express/bcrypt imports.
 * - Reuses the existing backend PE parser, analyzer, and heuristic-v1 ML engine directly.
 * - NEVER executes, spawns, or loads executable code from the inspected file.
 * - Authenticates every incoming message against a per-session random token using timingSafeEqual.
 */

export const MAX_SCAN_FILE_BYTES = 20 * 1024 * 1024;
export const SUPPORTED_EXTENSIONS = new Set([".exe", ".dll", ".sys"]);

export type OverallAssessment =
  | "no_suspicious_indicators"
  | "suspicious_detected"
  | "analysis_incomplete"
  | "unsupported_or_invalid";

export interface ScanRequestMessage {
  type: "scan";
  authToken: string;
  requestId: string;
  scanId: string;
  samplePath: string;
  originalFilename: string;
  maxSizeBytes?: number;
}

export interface HealthRequestMessage {
  type: "health";
  authToken: string;
  requestId: string;
}

export type WorkerInboundMessage = ScanRequestMessage | HealthRequestMessage;

export interface LocalScanReport {
  scanId: string;
  requestId: string;
  status: "completed" | "rejected" | "failed";
  assessment: OverallAssessment;
  assessmentSummary: string;
  startedAt: string;
  completedAt: string;
  file: {
    filename: string;
    fileSize: number;
    extension: string;
    fileType: string;
  };
  hashes?: {
    md5: string;
    sha1: string;
    sha256: string;
  };
  pe?: {
    architecture: string;
    machineType: string;
    is64Bit: boolean;
    entryPoint: string;
    imageBase: string;
    subsystem: string;
    compileTime: string | null;
    numberOfSections: number;
    entropy: number;
    isPacked: boolean;
    hasExports: boolean;
    suspiciousScore: number;
    isSuspicious: boolean;
    parserVersion: string;
    sections: Array<{
      name: string;
      virtualSize: number;
      rawSize: number;
      entropy: number;
      characteristics: string;
      isExecutable: boolean;
      isWritable: boolean;
    }>;
    imports: Array<{
      dllName: string;
      functionName: string;
      isOrdinal?: boolean;
      isSuspicious: number;
    }>;
  };
  indicators: Array<{
    type: string;
    severity: "low" | "medium" | "high" | "critical";
    description: string;
  }>;
  mlInference?: {
    available: boolean;
    engineType: string;
    isTrainedModel: boolean;
    explainabilityMethod: string;
    predictedFamily: string;
    confidence: number;
    probabilities: Record<string, number>;
    attributions: Array<{
      feature: string;
      label: string;
      value: string;
      impact: number;
      direction: "malicious" | "benign";
      description: string;
    }>;
    featureVector: Record<string, unknown>;
  };
  warnings: string[];
  errors: string[];
  tempFileCleaned: boolean;
  signatureAssessment?: AuthenticodeSignatureAssessment;
  threatAssessmentV2?: ThreatAssessmentV2;
}

interface ReusableAnalysisModules {
  PARSER_VERSION: string;
  validatePEBuffer: (buf: Buffer) => { valid: boolean; reason?: string; peOffset?: number };
  parsePEBinary: (buf: Buffer) => Record<string, unknown>;
  calculateEntropy: (buf: Buffer) => number;
  computeBufferHashes: (buf: Buffer) => { md5: string; sha1: string; sha256: string };
  extractFeatureVector: (peData: Record<string, unknown>, fileSize: number) => Record<string, unknown>;
  classifyAndExplain: (features: Record<string, unknown>) => Record<string, unknown>;
  INFERENCE_ENGINE: string;
}

let cachedModules: ReusableAnalysisModules | null = null;

async function loadReusableModules(): Promise<ReusableAnalysisModules> {
  if (cachedModules) return cachedModules;

  // Locate existing backend static analysis modules (zero code duplication)
  const backendSrcRoot =
    process.env.PE_GUARDIAN_BACKEND_SRC || path.resolve(__dirname, "../../backend/src");

  const peParserUrl = pathToFileURL(path.join(backendSrcRoot, "utils", "peParser.js")).href;
  const peAnalyserUrl = pathToFileURL(
    path.join(backendSrcRoot, "services", "peAnalyser.service.js")
  ).href;
  const mlUrl = pathToFileURL(
    path.join(backendSrcRoot, "services", "mlInference.service.js")
  ).href;

  // Use native runtime dynamic import so CommonJS TypeScript compiles it verbatim
  const dynamicImport = new Function("url", "return import(url);") as (
    url: string
  ) => Promise<Record<string, unknown>>;

  const [peParserMod, peAnalyserMod, mlMod] = await Promise.all([
    dynamicImport(peParserUrl),
    dynamicImport(peAnalyserUrl),
    dynamicImport(mlUrl),
  ]);

  cachedModules = {
    PARSER_VERSION: String(peParserMod.PARSER_VERSION || "1.1.0"),
    validatePEBuffer: peParserMod.validatePEBuffer as ReusableAnalysisModules["validatePEBuffer"],
    parsePEBinary: peParserMod.parsePEBinary as ReusableAnalysisModules["parsePEBinary"],
    calculateEntropy: peParserMod.calculateEntropy as ReusableAnalysisModules["calculateEntropy"],
    computeBufferHashes: peAnalyserMod.computeBufferHashes as ReusableAnalysisModules["computeBufferHashes"],
    extractFeatureVector: mlMod.extractFeatureVector as ReusableAnalysisModules["extractFeatureVector"],
    classifyAndExplain: mlMod.classifyAndExplain as ReusableAnalysisModules["classifyAndExplain"],
    INFERENCE_ENGINE: String(mlMod.INFERENCE_ENGINE || "heuristic-v1"),
  };

  return cachedModules;
}

export function verifyAgentToken(provided: unknown, expected: string): boolean {
  if (!expected || typeof provided !== "string" || provided.length === 0) {
    return false;
  }
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Safely read and statically analyze a single local PE file without executing it.
 * Detects file modification during read and handles malformed/corrupted files cleanly.
 */
export async function scanLocalFile(req: ScanRequestMessage): Promise<LocalScanReport> {
  const startedAt = new Date().toISOString();
  const maxBytes = Math.min(
    typeof req.maxSizeBytes === "number" && req.maxSizeBytes > 0
      ? req.maxSizeBytes
      : MAX_SCAN_FILE_BYTES,
    MAX_SCAN_FILE_BYTES
  );
  const safeName = path.basename(String(req.originalFilename || req.samplePath || "unknown"));
  const ext = path.extname(safeName).toLowerCase();
  const warnings: string[] = [];
  const errors: string[] = [];

  const baseReport = (
    status: LocalScanReport["status"],
    assessment: OverallAssessment,
    assessmentSummary: string,
    fileSize = 0,
    fileType = "Unknown"
  ): LocalScanReport => ({
    scanId: req.scanId,
    requestId: req.requestId,
    status,
    assessment,
    assessmentSummary,
    startedAt,
    completedAt: new Date().toISOString(),
    file: {
      filename: safeName,
      fileSize,
      extension: ext,
      fileType,
    },
    indicators: [],
    warnings,
    errors,
    tempFileCleaned: true,
  });

  if (typeof req.samplePath !== "string" || req.samplePath.trim().length === 0) {
    errors.push("Missing sample path.");
    return baseReport("rejected", "unsupported_or_invalid", "No valid file path supplied.");
  }

  const resolvedPath = path.resolve(req.samplePath);
  if (req.samplePath.includes("\0")) {
    errors.push("Invalid null byte in file path.");
    return baseReport("rejected", "unsupported_or_invalid", "Invalid file path.");
  }

  if (!SUPPORTED_EXTENSIONS.has(ext)) {
    errors.push(`Unsupported file extension "${ext || "(none)"}". Supported: .exe, .dll, .sys.`);
    return baseReport(
      "rejected",
      "unsupported_or_invalid",
      "Unsupported file format. Select a Windows PE file (.exe, .dll, .sys)."
    );
  }

  let statBefore: fs.Stats;
  try {
    statBefore = await fs.promises.lstat(resolvedPath);
  } catch (err) {
    const message = err instanceof Error ? err.message : "File could not be accessed.";
    errors.push(`Failed to inspect file: ${message}`);
    return baseReport("failed", "unsupported_or_invalid", "File could not be read.");
  }

  if (statBefore.isSymbolicLink() || !statBefore.isFile()) {
    errors.push("Target path must be a regular file (symbolic links and directories are rejected).");
    return baseReport("rejected", "unsupported_or_invalid", "Target is not a regular file.");
  }

  if (statBefore.size === 0) {
    errors.push("Selected file is empty (0 bytes).");
    return baseReport("rejected", "unsupported_or_invalid", "Empty file cannot be a valid PE binary.", 0, "Empty File");
  }

  if (statBefore.size > maxBytes) {
    errors.push(
      `File size (${(statBefore.size / (1024 * 1024)).toFixed(2)} MB) exceeds limit (${(
        maxBytes /
        (1024 * 1024)
      ).toFixed(0)} MB).`
    );
    return baseReport(
      "rejected",
      "unsupported_or_invalid",
      "File exceeds the maximum allowed scan size.",
      statBefore.size,
      "Oversized File"
    );
  }

  // Read file strictly in read-only mode without executing
  let buffer: Buffer;
  try {
    buffer = await fs.promises.readFile(resolvedPath);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unable to read file contents.";
    errors.push(`Read error: ${message}`);
    return baseReport("failed", "analysis_incomplete", "Failed to read file bytes.", statBefore.size);
  }

  // Detect modification during scanning
  try {
    const statAfter = await fs.promises.lstat(resolvedPath);
    if (statAfter.size !== statBefore.size || statAfter.mtimeMs !== statBefore.mtimeMs) {
      warnings.push("File metadata changed while reading; results reflect the captured snapshot.");
    }
  } catch {
    warnings.push("File became inaccessible after reading; results reflect the captured snapshot.");
  }

  const modules = await loadReusableModules();
  const hashes = modules.computeBufferHashes(buffer);

  // Check PE magic bytes and header bounds
  const validation = modules.validatePEBuffer(buffer);
  if (!validation.valid) {
    errors.push(validation.reason || "Invalid Windows PE signature.");
    return {
      ...baseReport(
        "completed",
        "unsupported_or_invalid",
        "File is not a valid Windows PE executable (missing or malformed MZ/PE headers).",
        buffer.length,
        "Invalid / Non-PE File"
      ),
      hashes,
      errors,
    };
  }

  // Attempt full PE32 / PE32+ static parsing
  let parsed: Record<string, unknown> | null = null;
  let parseFailed = false;
  try {
    parsed = modules.parsePEBinary(buffer);
  } catch (err) {
    parseFailed = true;
    const msg = err instanceof Error ? err.message : "PE parser encountered an unexpected error.";
    errors.push(`PE parser error: ${msg}`);
  }

  if (parseFailed || !parsed) {
    const entropy = modules.calculateEntropy(buffer);
    const incompleteIndicators =
      entropy > 7.0
        ? [
            {
              type: "entropy",
              severity: "high" as const,
              description: `High file entropy (${entropy}/8.0) on partially parsed PE file.`,
            },
          ]
        : [];
    const incompleteAssessment = evaluateThreatEvidence({
      sha256: hashes.sha256,
      parseStatus: "incomplete",
      entropy,
      isPacked: entropy > 7.0,
      sections: [],
      imports: [],
      indicators: incompleteIndicators,
    });

    return {
      scanId: req.scanId,
      requestId: req.requestId,
      status: "completed",
      assessment: "analysis_incomplete",
      assessmentSummary: incompleteAssessment.summary,
      startedAt,
      completedAt: new Date().toISOString(),
      file: {
        filename: safeName,
        fileSize: buffer.length,
        extension: ext,
        fileType: "Windows PE (Incomplete Parse)",
      },
      hashes,
      pe: {
        architecture: "Unknown",
        machineType: "Unparsed PE",
        is64Bit: false,
        entryPoint: "N/A",
        imageBase: "N/A",
        subsystem: "Unknown",
        compileTime: null,
        numberOfSections: 0,
        entropy,
        isPacked: entropy > 7.0,
        hasExports: false,
        suspiciousScore: entropy > 7.0 ? 40 : 10,
        isSuspicious: entropy > 7.0,
        parserVersion: modules.PARSER_VERSION,
        sections: [],
        imports: [],
      },
      indicators: incompleteIndicators,
      warnings,
      errors,
      tempFileCleaned: true,
      threatAssessmentV2: incompleteAssessment,
    };
  }

  const is64Bit = Boolean(parsed.is64Bit);
  const fileType = is64Bit ? "PE32+ (64-bit Windows Executable)" : "PE32 (32-bit Windows Executable)";
  const sections = (parsed.sections as LocalScanReport["pe"] extends undefined ? never : NonNullable<LocalScanReport["pe"]>["sections"]) || [];
  const imports = (parsed.imports as NonNullable<LocalScanReport["pe"]>["imports"]) || [];
  const indicators = (parsed.indicators as LocalScanReport["indicators"]) || [];
  const suspiciousScore = Number(parsed.suspiciousScore || 0);
  const isSuspicious = Boolean(parsed.isSuspicious);
  const compileTimeObj = parsed.compileTime instanceof Date ? parsed.compileTime : null;

  // Check for unusual section names (non-standard beyond common compiler sections)
  const commonSections = new Set([
    ".text",
    ".data",
    ".rdata",
    ".bss",
    ".rsrc",
    ".reloc",
    ".idata",
    ".edata",
    ".pdata",
    ".tls",
    ".debug",
    ".CRT",
    ".sxdata",
  ]);
  for (const sec of sections) {
    if (!commonSections.has(sec.name)) {
      warnings.push(`Non-standard section name observed: "${sec.name}".`);
    }
  }

  // Reuse existing heuristic-v1 ML inference engine without modifying its behavior
  let mlInference: LocalScanReport["mlInference"];
  try {
    const featureVector = modules.extractFeatureVector(
      {
        ...parsed,
        sections,
        imports,
        indicators,
      },
      buffer.length
    );
    const mlRes = modules.classifyAndExplain(featureVector);
    mlInference = {
      available: true,
      engineType: String(mlRes.engineType || modules.INFERENCE_ENGINE),
      isTrainedModel: Boolean(mlRes.isTrainedModel),
      explainabilityMethod: String(mlRes.explainabilityMethod || "rule-based-attribution"),
      predictedFamily: String(mlRes.predictedFamily || "Benign"),
      confidence: typeof mlRes.confidence === "number" ? mlRes.confidence : 0,
      probabilities: (mlRes.probabilities as Record<string, number>) || {},
      attributions: (mlRes.shapContributions as NonNullable<LocalScanReport["mlInference"]>["attributions"]) || [],
      featureVector,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Inference failed.";
    warnings.push(`Local inference unavailable: ${msg}`);
    mlInference = undefined;
  }

  // Read-only Windows Authenticode signature intelligence (runs only on valid PE files)
  const signatureAssessment = await inspectAuthenticodeSignature(resolvedPath);
  for (const w of signatureAssessment.warnings) {
    warnings.push(`Signature: ${w}`);
  }
  for (const e of signatureAssessment.verificationErrors) {
    warnings.push(`Signature verification: ${e}`);
  }

  // Re-check file metadata after signature verification to detect mid-inspection modification
  try {
    const statPostSig = await fs.promises.lstat(resolvedPath);
    if (statPostSig.size !== statBefore.size || statPostSig.mtimeMs !== statBefore.mtimeMs) {
      warnings.push("File metadata changed during signature inspection; signature result may reflect a different revision.");
    }
  } catch {
    warnings.push("File became inaccessible during signature inspection.");
  }

  const threatAssessmentV2 = evaluateThreatEvidence({
    sha256: hashes.sha256,
    parseStatus: "complete",
    entropy: Number(parsed.entropy || 0),
    isPacked: Boolean(parsed.isPacked),
    sections: sections.map((s) => ({
      name: s.name,
      entropy: s.entropy,
      isExecutable: Boolean(s.isExecutable),
      isWritable: Boolean(s.isWritable),
    })),
    imports: imports.map((i) => ({
      dllName: i.dllName,
      functionName: i.functionName,
      isSuspicious: i.isSuspicious ? 1 : 0,
    })),
    indicators,
    signatureAssessment,
  });

  const hasSuspiciousIndicators =
    threatAssessmentV2.detectionStatus === "suspicious" ||
    threatAssessmentV2.detectionStatus === "known_malware_detected";

  const assessment: OverallAssessment = hasSuspiciousIndicators
    ? "suspicious_detected"
    : "no_suspicious_indicators";

  const assessmentSummary = threatAssessmentV2.summary;

  return {
    scanId: req.scanId,
    requestId: req.requestId,
    status: "completed",
    assessment,
    assessmentSummary,
    startedAt,
    completedAt: new Date().toISOString(),
    file: {
      filename: safeName,
      fileSize: buffer.length,
      extension: ext,
      fileType,
    },
    hashes,
    pe: {
      architecture: is64Bit ? "x64 (64-bit)" : "x86 / 32-bit",
      machineType: String(parsed.machineType || "Unknown"),
      is64Bit,
      entryPoint: String(parsed.entryPoint || "N/A"),
      imageBase: String(parsed.imageBase || "N/A"),
      subsystem: String(parsed.subsystem || "Unknown"),
      compileTime: compileTimeObj ? compileTimeObj.toISOString() : null,
      numberOfSections: sections.length,
      entropy: Number(parsed.entropy || 0),
      isPacked: Boolean(parsed.isPacked),
      hasExports: Boolean(parsed.hasExports),
      suspiciousScore,
      isSuspicious,
      parserVersion: modules.PARSER_VERSION,
      sections: sections.map((s) => ({
        name: s.name,
        virtualSize: s.virtualSize,
        rawSize: s.rawSize,
        entropy: s.entropy,
        characteristics: s.characteristics,
        isExecutable: Boolean(s.isExecutable),
        isWritable: Boolean(s.isWritable),
      })),
      imports: imports.map((i) => ({
        dllName: i.dllName,
        functionName: i.functionName,
        isOrdinal: Boolean(i.isOrdinal),
        isSuspicious: i.isSuspicious ? 1 : 0,
      })),
    },
    indicators,
    mlInference,
    warnings,
    errors,
    tempFileCleaned: true,
    signatureAssessment,
    threatAssessmentV2,
  };
}

// Wire Electron utilityProcess parentPort listener when running inside Electron
const parentPort = (process as unknown as {
  parentPort?: {
    on: (event: string, listener: (msg: { data: unknown }) => void) => void;
    postMessage: (message: unknown) => void;
  };
}).parentPort;

if (parentPort) {
  const expectedToken = process.env.PE_GUARDIAN_AGENT_TOKEN || "";

  parentPort.on("message", (event) => {
    const data = event?.data as WorkerInboundMessage | undefined;
    if (!data || typeof data !== "object" || typeof data.requestId !== "string") {
      return;
    }

    if (!verifyAgentToken(data.authToken, expectedToken)) {
      parentPort.postMessage({
        requestId: data.requestId,
        type: "error",
        errorCode: "UNAUTHORIZED_AGENT_REQUEST",
        errorMessage: "Agent rejected request with invalid or missing session token.",
      });
      return;
    }

    if (data.type === "health") {
      parentPort.postMessage({
        requestId: data.requestId,
        type: "health",
        ok: true,
        pid: process.pid,
      });
      return;
    }

    if (data.type === "scan") {
      void scanLocalFile(data)
        .then((report) => {
          parentPort.postMessage({
            requestId: data.requestId,
            type: "scan-result",
            report,
          });
        })
        .catch((err) => {
          parentPort.postMessage({
            requestId: data.requestId,
            type: "error",
            errorCode: "WORKER_SCAN_EXCEPTION",
            errorMessage: err instanceof Error ? err.message : "Unexpected worker error.",
          });
        });
    }
  });
}

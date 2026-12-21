import path from "path";
import { fileURLToPath } from "url";
import dotenv from "dotenv";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const BACKEND_ROOT = path.resolve(__dirname, "../..");

const parsePositiveInt = (value, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) => {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    return fallback;
  }
  return parsed;
};

const parseOrigins = (raw) => {
  if (!raw || typeof raw !== "string") {
    return ["http://localhost:3000"];
  }
  return raw
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);
};

export const env = {
  nodeEnv: process.env.NODE_ENV || "development",
  isProduction: process.env.NODE_ENV === "production",
  port: parsePositiveInt(process.env.PORT, 5000, 1, 65535),
  databaseUrl: process.env.DATABASE_URL || "",
  jwtSecret: process.env.JWT_SECRET || "",
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || "7d",
  corsOrigins: parseOrigins(process.env.CORS_ORIGINS),
  maxUploadSizeMb: parsePositiveInt(process.env.MAX_UPLOAD_SIZE_MB, 20, 1, 100),
  sampleStorageDir: path.resolve(BACKEND_ROOT, process.env.SAMPLE_STORAGE_DIR || "quarantine"),
  keepUploadedSamples: process.env.KEEP_UPLOADED_SAMPLES === "true",
};

export const getMaxUploadSizeBytes = () => env.maxUploadSizeMb * 1024 * 1024;

/**
 * Validate critical environment variables before starting the HTTP server.
 * Never prints secret values.
 */
export const validateEnv = () => {
  const errors = [];

  if (!env.databaseUrl) {
    errors.push("DATABASE_URL is required.");
  }

  if (!env.jwtSecret) {
    errors.push("JWT_SECRET is required.");
  } else if (env.isProduction && env.jwtSecret.length < 32) {
    errors.push("JWT_SECRET must be at least 32 characters in production.");
  }

  if (errors.length > 0) {
    throw new Error(`Invalid environment configuration:\n- ${errors.join("\n- ")}`);
  }

  return true;
};

/**
 * Ensure a path resolves strictly inside the quarantine storage directory.
 */
export const isPathInsideQuarantine = (candidatePath) => {
  if (!candidatePath || typeof candidatePath !== "string") return false;
  const resolvedBase = path.resolve(env.sampleStorageDir);
  const resolvedTarget = path.resolve(candidatePath);
  const baseWithSep = resolvedBase.endsWith(path.sep) ? resolvedBase : resolvedBase + path.sep;
  return resolvedTarget.startsWith(baseWithSep);
};

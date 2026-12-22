import crypto from "crypto";
import fs from "fs";
import path from "path";
import multer from "multer";
import { env, getMaxUploadSizeBytes, isPathInsideQuarantine } from "../config/env.js";
import { sanitizeFilename } from "../utils/validation.js";

export const ALLOWED_EXTENSIONS = new Set([".exe", ".dll", ".sys"]);

const ensureQuarantineDir = () => {
  if (!fs.existsSync(env.sampleStorageDir)) {
    fs.mkdirSync(env.sampleStorageDir, { recursive: true });
  }
};

ensureQuarantineDir();

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    try {
      ensureQuarantineDir();
      cb(null, env.sampleStorageDir);
    } catch (error) {
      cb(error);
    }
  },
  filename: (req, file, cb) => {
    // Store with an opaque UUID and non-executable extension so samples
    // cannot be executed accidentally on Windows or overwrite app files.
    const safeStoredName = `${crypto.randomUUID()}.quarantine`;
    cb(null, safeStoredName);
  },
});

const fileFilter = (req, file, cb) => {
  const safeOriginalName = sanitizeFilename(file.originalname, "");
  const ext = path.extname(safeOriginalName).toLowerCase();

  if (!ALLOWED_EXTENSIONS.has(ext)) {
    const err = new Error("Only Windows PE files (.exe, .dll, .sys) are allowed");
    err.status = 400;
    return cb(err, false);
  }

  // Keep sanitized original filename attached for downstream storage
  file.originalname = safeOriginalName;
  return cb(null, true);
};

export const upload = multer({
  storage,
  fileFilter,
  limits: {
    fileSize: getMaxUploadSizeBytes(),
    files: 1,
    fields: 5,
    fieldSize: 64 * 1024,
  },
});

/**
 * Safely wrap Multer middleware so upload errors return clean 400/413 JSON responses
 * instead of falling through as HTTP 500.
 */
export const handleSingleSampleUpload = (req, res, next) => {
  upload.single("file")(req, res, (err) => {
    if (!err) {
      return next();
    }

    if (err instanceof multer.MulterError) {
      if (err.code === "LIMIT_FILE_SIZE") {
        return res.status(413).json({
          success: false,
          message: `File exceeds the maximum allowed size of ${env.maxUploadSizeMb} MB`,
        });
      }

      return res.status(400).json({
        success: false,
        message: err.message || "Malformed file upload",
      });
    }

    const status = err.status || 400;
    return res.status(status).json({
      success: false,
      message: err.message || "Invalid file upload",
    });
  });
};

/**
 * Remove a temporary sample file only if it resolves strictly inside the quarantine directory.
 */
export const safeRemoveQuarantineFile = async (filePath) => {
  if (!isPathInsideQuarantine(filePath)) return;
  try {
    await fs.promises.unlink(filePath);
  } catch (error) {
    if (error?.code !== "ENOENT") {
      throw error;
    }
  }
};

import express from "express";
import {
  analyzePEFile,
  getAnalysisById,
  getHistory,
  deleteAnalysisById,
} from "../controllers/analysis.controller.js";
import { verifyToken } from "../middleware/auth.middleware.js";
import { handleSingleSampleUpload } from "../middleware/upload.middleware.js";
import { createRateLimiter } from "../middleware/rateLimit.middleware.js";

const router = express.Router();

const uploadLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 30,
  keyPrefix: "upload",
  message: "Upload rate limit exceeded. Please wait before submitting more samples.",
});

/*
|--------------------------------------------------------------------------
| Upload & Analyze
|--------------------------------------------------------------------------
*/
router.post(
  "/upload",
  verifyToken,
  uploadLimiter,
  handleSingleSampleUpload,
  analyzePEFile
);

/*
|--------------------------------------------------------------------------
| User History & Record Operations (Ownership Enforced)
|--------------------------------------------------------------------------
*/
router.get("/history", verifyToken, getHistory);
router.get("/:id", verifyToken, getAnalysisById);
router.delete("/:id", verifyToken, deleteAnalysisById);

export default router;

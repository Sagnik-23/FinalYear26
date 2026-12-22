import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import { env } from "./config/env.js";
import { logger } from "./utils/logger.js";
import { createRateLimiter } from "./middleware/rateLimit.middleware.js";
import authRoutes from "./routes/auth.routes.js";
import analysisRoutes from "./routes/analysis.routes.js";

const app = express();

app.disable("x-powered-by");

/*
|--------------------------------------------------------------------------
| Security & Parsing Middlewares
|--------------------------------------------------------------------------
*/
app.use(
  cors({
    origin: (origin, callback) => {
      // Allow non-browser clients (curl, server-to-server, tests) with no Origin header
      if (!origin) return callback(null, true);
      if (env.corsOrigins.includes(origin)) {
        return callback(null, true);
      }
      const err = new Error("CORS origin not allowed");
      err.status = 403;
      return callback(err);
    },
    credentials: true,
    methods: ["GET", "POST", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "same-site" },
  })
);

if (process.env.NODE_ENV !== "test") {
  app.use(morgan(env.isProduction ? "combined" : "dev"));
}

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true, limit: "1mb" }));

const apiLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 250,
  keyPrefix: "api",
  message: "API rate limit exceeded. Please try again shortly.",
});

/*
|--------------------------------------------------------------------------
| Health Routes
|--------------------------------------------------------------------------
*/
app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "PE Guardian Backend Running",
    version: "1.1.0",
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    status: "ok",
    timestamp: new Date().toISOString(),
    environment: env.nodeEnv,
  });
});

/*
|--------------------------------------------------------------------------
| API Routes
|--------------------------------------------------------------------------
*/
app.use("/api", apiLimiter);
app.use("/api/auth", authRoutes);
app.use("/api/analyze", analysisRoutes);

/*
|--------------------------------------------------------------------------
| 404 Handler
|--------------------------------------------------------------------------
*/
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "Route not found",
  });
});

/*
|--------------------------------------------------------------------------
| Global Error Handler
|--------------------------------------------------------------------------
*/
app.use((err, req, res, next) => {
  void next;

  if (err?.type === "entity.parse.failed" || err instanceof SyntaxError) {
    return res.status(400).json({
      success: false,
      message: "Invalid JSON request body",
    });
  }

  if (err?.type === "entity.too.large") {
    return res.status(413).json({
      success: false,
      message: "Request body too large",
    });
  }

  const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 600
    ? err.status
    : 500;

  logger.error("Unhandled request error", {
    status,
    method: req.method,
    path: req.originalUrl,
    error: err?.message,
  });

  return res.status(status).json({
    success: false,
    message: status === 500 && env.isProduction ? "Internal Server Error" : (err?.message || "Internal Server Error"),
  });
});

export default app;

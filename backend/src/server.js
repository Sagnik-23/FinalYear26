import app from "./app.js";
import { env, validateEnv } from "./config/env.js";
import { logger } from "./utils/logger.js";

validateEnv();

const server = app.listen(env.port, () => {
  logger.info(`PE Guardian server listening on port ${env.port}`, {
    environment: env.nodeEnv,
    corsOrigins: env.corsOrigins,
    maxUploadSizeMb: env.maxUploadSizeMb,
    keepUploadedSamples: env.keepUploadedSamples,
  });
});

// Defensive HTTP timeouts
server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;
server.requestTimeout = 60_000;

const shutdown = (signal) => {
  logger.info(`Received ${signal}, shutting down gracefully...`);
  server.close(() => {
    logger.info("HTTP server closed");
    process.exit(0);
  });

  setTimeout(() => {
    logger.error("Forced shutdown after timeout");
    process.exit(1);
  }, 10_000).unref();
};

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

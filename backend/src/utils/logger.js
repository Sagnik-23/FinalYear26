const REDACTED_KEYS = new Set([
  "password",
  "token",
  "authorization",
  "jwt_secret",
  "jwtsecret",
  "database_url",
  "databaseurl",
  "secret",
  "cookie",
]);

const redactMeta = (meta) => {
  if (!meta || typeof meta !== "object") return meta;
  if (meta instanceof Error) {
    return { name: meta.name, message: meta.message };
  }
  const clean = {};
  for (const [key, value] of Object.entries(meta)) {
    if (REDACTED_KEYS.has(key.toLowerCase())) {
      clean[key] = "[REDACTED]";
    } else if (value && typeof value === "object" && !Array.isArray(value)) {
      clean[key] = redactMeta(value);
    } else {
      clean[key] = value;
    }
  }
  return clean;
};

const writeLog = (level, message, meta) => {
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    message,
    ...(meta !== undefined ? { meta: redactMeta(meta) } : {}),
  };

  const line = JSON.stringify(entry);
  if (level === "error") {
    console.error(line);
  } else if (level === "warn") {
    console.warn(line);
  } else {
    console.log(line);
  }
};

export const logger = {
  info: (message, meta) => writeLog("info", message, meta),
  warn: (message, meta) => writeLog("warn", message, meta),
  error: (message, meta) => writeLog("error", message, meta),
};

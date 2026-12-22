import path from "path";

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export const normalizeEmail = (email) => {
  if (typeof email !== "string") return "";
  return email.trim().toLowerCase();
};

export const isValidEmail = (email) => {
  const normalized = normalizeEmail(email);
  return normalized.length >= 5 && normalized.length <= 255 && EMAIL_REGEX.test(normalized);
};

export const validateRegisterInput = (body) => {
  const errors = [];
  const name = typeof body?.name === "string" ? body.name.trim() : "";
  const email = normalizeEmail(body?.email);
  const password = typeof body?.password === "string" ? body.password : "";

  if (!name || name.length < 2 || name.length > 255) {
    errors.push("Name must be between 2 and 255 characters.");
  }

  if (!isValidEmail(email)) {
    errors.push("A valid email address is required.");
  }

  if (password.length < 8) {
    errors.push("Password must be at least 8 characters long.");
  } else if (password.length > 128) {
    errors.push("Password must not exceed 128 characters.");
  }

  return {
    valid: errors.length === 0,
    errors,
    data: { name, email, password },
  };
};

export const validateLoginInput = (body) => {
  const errors = [];
  const email = normalizeEmail(body?.email);
  const password = typeof body?.password === "string" ? body.password : "";

  if (!isValidEmail(email)) {
    errors.push("A valid email address is required.");
  }

  if (!password || password.length > 128) {
    errors.push("Password is required.");
  }

  return {
    valid: errors.length === 0,
    errors,
    data: { email, password },
  };
};

export const parsePositiveId = (rawId) => {
  if (typeof rawId !== "string" && typeof rawId !== "number") return null;
  const str = String(rawId).trim();
  if (!/^\d+$/.test(str)) return null;
  const num = Number(str);
  if (!Number.isSafeInteger(num) || num <= 0 || num > 2147483647) return null;
  return num;
};

/**
 * Strip directory traversal segments, control characters, and reserved chars
 * from user-supplied filenames before storing or displaying them.
 */
export const sanitizeFilename = (filename, fallback = "sample.exe") => {
  if (typeof filename !== "string" || filename.trim().length === 0) {
    return fallback;
  }
  // Remove null bytes and normalize slashes, then take basename only
  const normalized = filename.replace(/\0/g, "").replace(/\\/g, "/");
  const base = path.posix.basename(normalized);
  const cleaned = base
    .replace(/[\x00-\x1f\x7f<>:"/\\|?*]/g, "_")
    .replace(/\.{2,}/g, ".")
    .trim();

  if (!cleaned || cleaned === "." || cleaned === "..") {
    return fallback;
  }

  if (cleaned.length <= 240) {
    return cleaned;
  }

  const ext = path.posix.extname(cleaned).slice(0, 16);
  const stem = cleaned.slice(0, 240 - ext.length);
  return `${stem}${ext}`;
};

export const parsePagination = (query) => {
  const rawPage = Number.parseInt(query?.page, 10);
  const rawLimit = Number.parseInt(query?.limit, 10);

  const page = Number.isFinite(rawPage) && rawPage > 0 ? rawPage : 1;
  const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(rawLimit, 100) : 50;
  const offset = (page - 1) * limit;
  const search = typeof query?.search === "string" ? query.search.trim().slice(0, 120) : "";

  return { page, limit, offset, search };
};

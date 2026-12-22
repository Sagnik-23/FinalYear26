import fs from "fs";
import path from "path";

export const DESKTOP_CONFIG = {
  appName: "PE Guardian",
  projectRepoUrl: "https://github.com/Sagnik-23/FinalYear26",
  defaultDevUrl: "http://localhost:3000",
  defaultRemoteApiOrigin: "http://localhost:5000",
  startupHealthTimeoutMs: 15_000,
  startupPollIntervalMs: 300,
  minWidth: 1024,
  minHeight: 680,
  defaultWidth: 1360,
  defaultHeight: 860,
} as const;

/**
 * Parse and validate the configured frontend development URL.
 * Only loopback http:// origins are permitted during desktop development.
 */
export function resolveRendererOrigin(): { url: string; origin: string } {
  const raw = process.env.DESKTOP_DEV_URL?.trim() || DESKTOP_CONFIG.defaultDevUrl;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`Invalid DESKTOP_DEV_URL: "${raw}"`);
  }

  const isLoopback =
    parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "::1";
  if (parsed.protocol !== "http:" || !isLoopback) {
    throw new Error(
      `DESKTOP_DEV_URL must use http:// on a loopback interface (got "${parsed.origin}")`
    );
  }

  return { url: parsed.toString(), origin: parsed.origin };
}

/**
 * Resolve the remote application API origin allowed in CSP connect-src.
 */
export function resolveAllowedApiOrigin(): string {
  const raw = process.env.DESKTOP_API_ORIGIN?.trim() || DESKTOP_CONFIG.defaultRemoteApiOrigin;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return DESKTOP_CONFIG.defaultRemoteApiOrigin;
    }
    return parsed.origin;
  } catch {
    return DESKTOP_CONFIG.defaultRemoteApiOrigin;
  }
}

/**
 * Resolve the existing application icon asset for the Windows title bar & taskbar.
 */
export function resolveAppIconPath(): string | undefined {
  const candidates = [
    path.resolve(__dirname, "../../frontend/app/favicon.ico"),
    path.resolve(__dirname, "../assets/icon.ico"),
  ];
  return candidates.find((candidate) => fs.existsSync(candidate));
}

/**
 * Resolve an internal navigation path strictly within the trusted renderer origin.
 */
export function resolveSafeRouteUrl(rendererOrigin: string, routePath: string): string {
  if (typeof routePath !== "string" || !routePath.startsWith("/") || routePath.startsWith("//")) {
    throw new Error(`Invalid internal desktop route: "${routePath}"`);
  }
  const target = new URL(routePath, rendererOrigin);
  if (target.origin !== rendererOrigin) {
    throw new Error(`Resolved route escaped trusted origin: "${target.toString()}"`);
  }
  return target.toString();
}

/**
 * Build a restrictive Content Security Policy header.
 * Allows inline styles for Tailwind/Next runtime and strictly scoped connect-src origins.
 */
export function buildContentSecurityPolicy(rendererOrigin: string, apiOrigin: string): string {
  const isDev = process.env.NODE_ENV !== "production";
  const connectSources = new Set<string>(["'self'", rendererOrigin, apiOrigin]);
  if (isDev) {
    connectSources.add(rendererOrigin.replace(/^http:/, "ws:"));
  }

  return [
    "default-src 'self'",
    // Next.js hydration scripts require 'unsafe-inline' in dev; tighten with nonces/hashes when packaged
    isDev ? "script-src 'self' 'unsafe-inline' 'unsafe-eval'" : "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    `connect-src ${Array.from(connectSources).join(" ")}`,
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ].join("; ");
}

/**
 * Validate whether an IPC sender URL belongs to the trusted renderer origin.
 */
export function isTrustedSenderUrl(senderUrl: string, allowedOrigin: string): boolean {
  if (!senderUrl) return false;
  try {
    return new URL(senderUrl).origin === allowedOrigin;
  } catch {
    return false;
  }
}

/**
 * Allow opening only explicit https:// URLs in the user's system browser.
 */
export function isAllowedExternalUrl(rawUrl: unknown): rawUrl is string {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 2048) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "https:";
  } catch {
    return false;
  }
}

import { execFile } from "child_process";
import fs from "fs";
import path from "path";

export type CryptographicStatus =
  | "not_signed"
  | "valid"
  | "invalid_or_modified"
  | "incomplete"
  | "error";

export type TrustStatus =
  | "not_applicable"
  | "trusted"
  | "expired"
  | "untrusted_chain"
  | "revoked"
  | "unknown"
  | "incomplete";

export type RevocationStatus =
  | "not_checked_disabled"
  | "cache_checked_valid"
  | "revoked"
  | "unavailable"
  | "not_applicable";

export type TimestampStatus =
  | "absent"
  | "present_valid"
  | "present_invalid"
  | "present_unverified";

export interface AuthenticodeSignatureAssessment {
  signaturePresent: boolean;
  cryptographicStatus: CryptographicStatus;
  trustStatus: TrustStatus;
  publisherName: string | null;
  certificateSubject: string | null;
  certificateIssuer: string | null;
  certificateThumbprint: string | null;
  validFrom: string | null;
  validTo: string | null;
  timestampPresent: boolean;
  timestampStatus: TimestampStatus;
  revocationStatus: RevocationStatus;
  verificationMethod: "winverifytrust-cryptquery-v1" | "unavailable";
  verificationErrors: string[];
  warnings: string[];
}

export const SIGCHECK_TIMEOUT_MS = 5000;

export function resolveSigCheckHelperPath(): string {
  if (process.env.PE_GUARDIAN_SIGCHECK_PATH) {
    return process.env.PE_GUARDIAN_SIGCHECK_PATH;
  }
  const resourcesPath = (process as unknown as { resourcesPath?: string }).resourcesPath;
  if (resourcesPath) {
    const packagedCandidate = path.join(resourcesPath, "bin", "pe-guardian-sigcheck.exe");
    if (fs.existsSync(packagedCandidate)) {
      return packagedCandidate;
    }
  }
  return path.join(__dirname, "bin", "pe-guardian-sigcheck.exe");
}

export function createUnavailableSignatureAssessment(
  reason: string,
  isError = false
): AuthenticodeSignatureAssessment {
  return {
    signaturePresent: false,
    cryptographicStatus: isError ? "error" : "incomplete",
    trustStatus: "incomplete",
    publisherName: null,
    certificateSubject: null,
    certificateIssuer: null,
    certificateThumbprint: null,
    validFrom: null,
    validTo: null,
    timestampPresent: false,
    timestampStatus: "absent",
    revocationStatus: "unavailable",
    verificationMethod: "unavailable",
    verificationErrors: isError ? [reason] : [],
    warnings: isError ? [] : [reason],
  };
}

const VALID_CRYPTO = new Set<CryptographicStatus>([
  "not_signed",
  "valid",
  "invalid_or_modified",
  "incomplete",
  "error",
]);
const VALID_TRUST = new Set<TrustStatus>([
  "not_applicable",
  "trusted",
  "expired",
  "untrusted_chain",
  "revoked",
  "unknown",
  "incomplete",
]);
const VALID_REVOCATION = new Set<RevocationStatus>([
  "not_checked_disabled",
  "cache_checked_valid",
  "revoked",
  "unavailable",
  "not_applicable",
]);
const VALID_TIMESTAMP = new Set<TimestampStatus>([
  "absent",
  "present_valid",
  "present_invalid",
  "present_unverified",
]);

function nullableString(v: unknown): string | null {
  return typeof v === "string" && v.length > 0 ? v : null;
}

function stringArray(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((item): item is string => typeof item === "string") : [];
}

export function parseSigCheckJson(raw: string): AuthenticodeSignatureAssessment {
  let parsed: Record<string, unknown>;
  try {
    const obj = JSON.parse(raw);
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      throw new Error("Expected JSON object.");
    }
    parsed = obj as Record<string, unknown>;
  } catch (err) {
    return createUnavailableSignatureAssessment(
      `Malformed signature helper output: ${err instanceof Error ? err.message : "invalid JSON"}`,
      true
    );
  }

  const cryptographicStatus = VALID_CRYPTO.has(parsed.cryptographicStatus as CryptographicStatus)
    ? (parsed.cryptographicStatus as CryptographicStatus)
    : "error";
  const trustStatus = VALID_TRUST.has(parsed.trustStatus as TrustStatus)
    ? (parsed.trustStatus as TrustStatus)
    : "unknown";
  const revocationStatus = VALID_REVOCATION.has(parsed.revocationStatus as RevocationStatus)
    ? (parsed.revocationStatus as RevocationStatus)
    : "unavailable";
  const timestampStatus = VALID_TIMESTAMP.has(parsed.timestampStatus as TimestampStatus)
    ? (parsed.timestampStatus as TimestampStatus)
    : "absent";

  return {
    signaturePresent: Boolean(parsed.signaturePresent),
    cryptographicStatus,
    trustStatus,
    publisherName: nullableString(parsed.publisherName),
    certificateSubject: nullableString(parsed.certificateSubject),
    certificateIssuer: nullableString(parsed.certificateIssuer),
    certificateThumbprint: nullableString(parsed.certificateThumbprint),
    validFrom: nullableString(parsed.validFrom),
    validTo: nullableString(parsed.validTo),
    timestampPresent: Boolean(parsed.timestampPresent),
    timestampStatus,
    revocationStatus,
    verificationMethod:
      parsed.verificationMethod === "winverifytrust-cryptquery-v1"
        ? "winverifytrust-cryptquery-v1"
        : "unavailable",
    verificationErrors: stringArray(parsed.verificationErrors),
    warnings: stringArray(parsed.warnings),
  };
}

/**
 * Inspect Windows Authenticode signature strictly read-only via the compiled WinVerifyTrust helper.
 * Never executes the target PE, never uses a shell, never initiates outbound network requests.
 */
export async function inspectAuthenticodeSignature(
  filePath: string,
  options?: { helperPath?: string; timeoutMs?: number }
): Promise<AuthenticodeSignatureAssessment> {
  if (typeof filePath !== "string" || filePath.trim().length === 0 || filePath.includes("\0")) {
    return createUnavailableSignatureAssessment("Invalid file path for signature inspection.", true);
  }

  const helperPath = options?.helperPath ?? resolveSigCheckHelperPath();
  const timeoutMs = options?.timeoutMs ?? SIGCHECK_TIMEOUT_MS;

  if (process.platform !== "win32" && !options?.helperPath) {
    return createUnavailableSignatureAssessment(
      "Windows Authenticode verification is unavailable on non-Windows platforms."
    );
  }

  if (!fs.existsSync(helperPath)) {
    return createUnavailableSignatureAssessment(
      `Signature verification helper not found (${path.basename(helperPath)}).`
    );
  }

  return new Promise<AuthenticodeSignatureAssessment>((resolve) => {
    execFile(
      helperPath,
      [path.resolve(filePath)],
      {
        timeout: timeoutMs,
        maxBuffer: 256 * 1024,
        windowsHide: true,
        shell: false,
      },
      (err, stdout) => {
        if (err) {
          const isTimeout = Boolean((err as { killed?: boolean }).killed) || /timed? ?out/i.test(err.message);
          resolve(
            createUnavailableSignatureAssessment(
              isTimeout
                ? `Signature verification timed out after ${timeoutMs}ms.`
                : `Signature verification helper failed: ${err.message}`,
              !isTimeout
            )
          );
          return;
        }
        resolve(parseSigCheckJson(stdout));
      }
    );
  });
}

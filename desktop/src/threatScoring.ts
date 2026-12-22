/**
 * Phase 2.3 — Evidence-Based Threat Taxonomy & Risk Scoring Engine
 *
 * Design principles:
 * - Separates Threat Classification, Risk Score (0-100), Estimated Confidence (0-1),
 *   Severity, Detection Status, and Evidence list.
 * - Risk score is NOT a statistical probability of malice.
 * - Confidence is explicitly tagged as "estimated_heuristic" (NOT calibrated ML probability).
 * - Uses correlatedGroup deduplication so related indicators never double-count into extreme scores.
 * - Distinguishes legitimate RMM / dual-use remote admin tools from Remote Access Trojans (RATs).
 * - Valid digital signatures reduce uncertainty but never guarantee safety.
 * - Unsigned files are never classified as malware solely for being unsigned.
 */

import type { AuthenticodeSignatureAssessment } from "./signatureInspector";

export type MalwareClass =
  | "trojan"
  | "ransomware"
  | "spyware"
  | "worm"
  | "virus"
  | "rootkit"
  | "backdoor"
  | "remote_access_trojan"
  | "downloader"
  | "dropper"
  | "adware"
  | "cryptominer"
  | "potentially_unwanted_application";

export type SoftwareCategory =
  | "legitimate_software"
  | "rmm_software"
  | "remote_administration"
  | "dual_use_utility"
  | "security_tool"
  | "unknown_unclassified";

export type DetectionStatus =
  | "no_suspicious_indicators"
  | "suspicious"
  | "known_malware_detected"
  | "potentially_unwanted"
  | "dual_use"
  | "unknown"
  | "incomplete";

export type SeverityLevel = "info" | "low" | "medium" | "high" | "critical";
export type EvidenceStrength = "weak" | "moderate" | "strong" | "corroborated";

export interface EvidenceItem {
  id: string;
  correlatedGroup: string;
  signal: string;
  strength: EvidenceStrength;
  rawPoints: number;
  appliedPoints: number;
  description: string;
}

export interface SignatureMetadata {
  status: "valid" | "invalid" | "unsigned" | "unknown";
  publisher?: string;
}

export interface ScoringInput {
  sha256?: string;
  knownMalwareHashes?: Set<string>;
  knownMalwareFamily?: MalwareClass;
  parseStatus: "complete" | "incomplete" | "invalid";
  entropy: number;
  isPacked: boolean;
  sections: Array<{
    name: string;
    entropy: number;
    isExecutable: boolean;
    isWritable: boolean;
  }>;
  imports: Array<{
    dllName: string;
    functionName: string;
    isSuspicious: number;
  }>;
  indicators: Array<{
    type: string;
    severity: "low" | "medium" | "high" | "critical";
    description: string;
  }>;
  signature?: SignatureMetadata;
  signatureAssessment?: AuthenticodeSignatureAssessment;
  reputation?: "trusted" | "malicious" | "suspicious" | "unknown";
}

export interface ThreatAssessmentV2 {
  engineVersion: "evidence-v2";
  detectionStatus: DetectionStatus;
  softwareCategory: SoftwareCategory;
  malwareClass: MalwareClass | null;
  displayClassification: string;
  riskScore: number; // 0-100 heuristic evidence score (NOT a probability)
  confidence: number; // 0-1 estimated heuristic confidence
  confidenceLevel: "low" | "moderate" | "high";
  confidenceType: "estimated_heuristic";
  confidenceNote: string;
  severity: SeverityLevel;
  summary: string;
  classificationRationale: string;
  contradictorySignals: string[];
  evidence: EvidenceItem[];
}

const KNOWN_COMMON_SECTIONS = new Set([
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

function countMatchingImports(
  imports: ScoringInput["imports"],
  pattern: RegExp
): string[] {
  const matched = new Set<string>();
  for (const imp of imports) {
    if (pattern.test(imp.functionName)) {
      matched.add(imp.functionName);
    }
  }
  return Array.from(matched);
}

/**
 * Deduplicate correlated indicators so multiple signals in the same group
 * don't stack linearly into false-positive extreme scores.
 * Strongest signal receives 100%, each additional signal contributes 20% (capped).
 */
function applyCorrelatedGroupScoring(rawItems: Omit<EvidenceItem, "appliedPoints">[]): {
  score: number;
  evidence: EvidenceItem[];
} {
  const groups = new Map<string, Omit<EvidenceItem, "appliedPoints">[]>();
  for (const item of rawItems) {
    const list = groups.get(item.correlatedGroup) || [];
    list.push(item);
    groups.set(item.correlatedGroup, list);
  }

  let total = 0;
  const evidence: EvidenceItem[] = [];

  for (const [, items] of groups.entries()) {
    const sorted = [...items].sort((a, b) => b.rawPoints - a.rawPoints);
    sorted.forEach((item, index) => {
      const appliedPoints =
        item.rawPoints < 0
          ? item.rawPoints
          : index === 0
          ? item.rawPoints
          : Math.round(item.rawPoints * 0.2);
      total += appliedPoints;
      evidence.push({ ...item, appliedPoints });
    });
  }

  return { score: total, evidence };
}

function confidenceLevelFromValue(confidence: number): "low" | "moderate" | "high" {
  if (confidence >= 0.75) return "high";
  if (confidence >= 0.5) return "moderate";
  return "low";
}

function severityFromRisk(status: DetectionStatus, riskScore: number): SeverityLevel {
  if (status === "known_malware_detected" || riskScore >= 85) return "critical";
  if (riskScore >= 65) return "high";
  if (riskScore >= 40) return "medium";
  if (riskScore >= 18) return "low";
  return "info";
}

/**
 * Compute transparent, evidence-based classification and risk score.
 */
export function evaluateThreatEvidence(input: ScoringInput): ThreatAssessmentV2 {
  const sigAssess = input.signatureAssessment;
  const signatureStatus: SignatureMetadata["status"] = sigAssess
    ? !sigAssess.signaturePresent && sigAssess.cryptographicStatus === "not_signed"
      ? "unsigned"
      : sigAssess.cryptographicStatus === "valid" && sigAssess.trustStatus === "trusted"
      ? "valid"
      : sigAssess.cryptographicStatus === "invalid_or_modified" || sigAssess.trustStatus === "revoked"
      ? "invalid"
      : "unknown"
    : input.signature?.status || "unknown";
  const signaturePublisher = sigAssess?.publisherName || input.signature?.publisher;
  const reputation = input.reputation || "unknown";
  const rawEvidence: Omit<EvidenceItem, "appliedPoints">[] = [];

  // 1. Handle invalid or incomplete parses upfront
  if (input.parseStatus === "invalid") {
    return {
      engineVersion: "evidence-v2",
      detectionStatus: "unknown",
      softwareCategory: "unknown_unclassified",
      malwareClass: null,
      displayClassification: "Invalid / Non-PE File",
      riskScore: 0,
      confidence: 0,
      confidenceLevel: "low",
      confidenceType: "estimated_heuristic",
      confidenceNote: "File could not be parsed as a valid Windows PE binary.",
      severity: "info",
      summary: "Unsupported or invalid PE structure; no malware verdict can be issued.",
      classificationRationale:
        "Missing or malformed MZ/PE headers prevented static PE feature extraction.",
      contradictorySignals: [],
      evidence: [],
    };
  }

  // 2. Confirmed known-malware hash match (strongest possible evidence)
  const isKnownMalwareHash =
    Boolean(input.sha256 && input.knownMalwareHashes?.has(input.sha256.toLowerCase())) ||
    reputation === "malicious";

  if (isKnownMalwareHash) {
    rawEvidence.push({
      id: "known_malware_hash",
      correlatedGroup: "reputation",
      signal: "Confirmed Malicious Hash / Reputation",
      strength: "corroborated",
      rawPoints: 95,
      description: "File SHA-256 matched a confirmed malicious hash or reputation indicator.",
    });
  }

  // 3. Extract behavioral-capability API families
  const injectionApis = countMatchingImports(
    input.imports,
    /CreateRemoteThread|QueueUserAPC|SetThreadContext|NtCreateThread/i
  );
  const memoryApis = countMatchingImports(
    input.imports,
    /VirtualAlloc|VirtualProtect|WriteProcessMemory/i
  );
  const executionApis = countMatchingImports(
    input.imports,
    /WinExec|ShellExecute|CreateProcess/i
  );
  const downloaderApis = countMatchingImports(
    input.imports,
    /URLDownloadToFile|InternetOpenUrl/i
  );
  const networkApis = countMatchingImports(
    input.imports,
    /InternetOpen|URLDownload|connect|WSAStartup/i
  );
  const cryptoApis = countMatchingImports(
    input.imports,
    /CryptEncrypt|CryptDecrypt|CryptGenKey/i
  );
  const inputHookApis = countMatchingImports(
    input.imports,
    /SetWindowsHookEx|GetAsyncKeyState|GetKeyState/i
  );
  const antiDebugApis = countMatchingImports(
    input.imports,
    /IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess/i
  );

  // 4. Populate grouped evidence
  const wxSections = input.sections.filter((s) => s.isExecutable && s.isWritable);
  if (wxSections.length > 0) {
    rawEvidence.push({
      id: "wx_section",
      correlatedGroup: "memory_protection",
      signal: "Writable & Executable Section (W^X)",
      strength: "strong",
      rawPoints: 24,
      description: `${wxSections.length} section(s) marked both WRITABLE and EXECUTABLE (${wxSections
        .map((s) => s.name)
        .join(", ")}).`,
    });
  }

  if (input.entropy > 7.2) {
    rawEvidence.push({
      id: "high_overall_entropy",
      correlatedGroup: "entropy_packing",
      signal: "High Overall Shannon Entropy",
      strength: "weak",
      rawPoints: 14,
      description: `Overall entropy ${input.entropy}/8.0 may indicate packing, compression, or embedded encrypted resources.`,
    });
  }
  const highEntropySections = input.sections.filter((s) => s.entropy > 7.3);
  if (highEntropySections.length > 0) {
    rawEvidence.push({
      id: "high_section_entropy",
      correlatedGroup: "entropy_packing",
      signal: "High-Entropy PE Section(s)",
      strength: "weak",
      rawPoints: 12,
      description: `Section(s) with entropy > 7.3: ${highEntropySections
        .map((s) => `${s.name} (${s.entropy})`)
        .join(", ")}.`,
    });
  }

  const unusualSections = input.sections.filter((s) => !KNOWN_COMMON_SECTIONS.has(s.name));
  if (unusualSections.length > 0) {
    rawEvidence.push({
      id: "unusual_section_names",
      correlatedGroup: "entropy_packing",
      signal: "Unusual Section Names",
      strength: "weak",
      rawPoints: 6,
      description: `Non-standard section name(s): ${unusualSections.map((s) => s.name).join(", ")}.`,
    });
  }

  if (injectionApis.length > 0) {
    rawEvidence.push({
      id: "thread_injection_apis",
      correlatedGroup: "process_injection",
      signal: "Remote Thread / Code Injection APIs",
      strength: "strong",
      rawPoints: 26,
      description: `Imports injection-capable API(s): ${injectionApis.join(", ")}.`,
    });
  }

  if (memoryApis.length >= 2) {
    rawEvidence.push({
      id: "memory_manipulation_apis",
      correlatedGroup: "process_injection",
      signal: "Multiple Memory-Manipulation APIs",
      strength: "moderate",
      rawPoints: 18,
      description: `Imports multiple memory APIs: ${memoryApis.join(", ")}.`,
    });
  } else if (memoryApis.length === 1) {
    rawEvidence.push({
      id: "single_memory_api",
      correlatedGroup: "process_injection",
      signal: "Memory Allocation / Protection API",
      strength: "weak",
      rawPoints: 7,
      description: `Imports memory API: ${memoryApis[0]} (common in legitimate JIT/runtimes too).`,
    });
  }

  if (downloaderApis.length > 0) {
    rawEvidence.push({
      id: "downloader_apis",
      correlatedGroup: "network_delivery",
      signal: "URL / Payload Download APIs",
      strength: "moderate",
      rawPoints: 16,
      description: `Imports downloader API(s): ${downloaderApis.join(", ")}.`,
    });
  } else if (networkApis.length > 0 && executionApis.length > 0) {
    rawEvidence.push({
      id: "network_plus_exec",
      correlatedGroup: "network_delivery",
      signal: "Combined Network & Process Execution APIs",
      strength: "weak",
      rawPoints: 10,
      description: "Imports both network and process-execution APIs (also typical in installers, browsers, and RMM tools).",
    });
  }

  if (cryptoApis.length > 0) {
    rawEvidence.push({
      id: "crypto_apis",
      correlatedGroup: "cryptography",
      signal: "Cryptographic APIs",
      strength: input.entropy > 7.2 ? "moderate" : "weak",
      rawPoints: input.entropy > 7.2 ? 15 : 5,
      description: `Imports cryptographic API(s): ${cryptoApis.join(", ")}.`,
    });
  }

  if (inputHookApis.length > 0) {
    rawEvidence.push({
      id: "input_hook_apis",
      correlatedGroup: "input_monitoring",
      signal: "Input Capture / Hooking APIs",
      strength: "weak",
      rawPoints: 9,
      description: `Imports input-hook API(s): ${inputHookApis.join(", ")} (used by both spyware and legitimate remote-desktop/accessibility tools).`,
    });
  }

  if (antiDebugApis.length > 0) {
    rawEvidence.push({
      id: "anti_debug_apis",
      correlatedGroup: "evasion",
      signal: "Anti-Debugging / Inspection APIs",
      strength: "weak",
      rawPoints: 8,
      description: `Imports debugger-check API(s): ${antiDebugApis.join(", ")} (also present in standard MSVC/CRT runtimes).`,
    });
  }

  if (input.indicators.some((i) => i.type === "malformed_header")) {
    rawEvidence.push({
      id: "malformed_header",
      correlatedGroup: "pe_anomaly",
      signal: "Abnormal / Malformed PE Header",
      strength: "moderate",
      rawPoints: 14,
      description: "PE header contains out-of-bounds or anomalous structural values.",
    });
  }

  if (sigAssess) {
    if (sigAssess.cryptographicStatus === "invalid_or_modified") {
      rawEvidence.push({
        id: "invalid_signature",
        correlatedGroup: "signature",
        signal: "Invalid / Modified Authenticode Signature",
        strength: "moderate",
        rawPoints: 15,
        description: "Embedded Authenticode digest check failed (file contents or signature appear altered).",
      });
    } else if (sigAssess.trustStatus === "revoked") {
      rawEvidence.push({
        id: "revoked_signature",
        correlatedGroup: "signature",
        signal: "Revoked Signing Certificate",
        strength: "strong",
        rawPoints: 35,
        description: "Windows cached revocation data indicates the signing certificate was revoked.",
      });
    } else if (sigAssess.trustStatus === "expired") {
      rawEvidence.push({
        id: "expired_signature",
        correlatedGroup: "signature",
        signal: "Expired Signing Certificate",
        strength: "weak",
        rawPoints: 0,
        description: "Signer certificate is expired. Expiration does not prove cryptographic invalidity or malice.",
      });
    } else if (sigAssess.trustStatus === "untrusted_chain") {
      rawEvidence.push({
        id: "untrusted_signature_chain",
        correlatedGroup: "signature",
        signal: "Untrusted Certificate Chain",
        strength: "weak",
        rawPoints: 0,
        description: "Signature certificate chain is not trusted by Windows policy (e.g., self-signed or private CA).",
      });
    } else if (sigAssess.cryptographicStatus === "valid" && sigAssess.trustStatus === "trusted") {
      // Valid & trusted signature is contextual evidence ONLY: 0 risk-score reduction.
      rawEvidence.push({
        id: "valid_signature",
        correlatedGroup: "signature",
        signal: "Valid & Trusted Authenticode Signature",
        strength: "moderate",
        rawPoints: 0,
        description: `Verified Authenticode signature${
          signaturePublisher ? ` (${signaturePublisher})` : ""
        }. Contextual evidence only — does not reduce risk score or guarantee safety.`,
      });
    }
    // Note: not_signed, incomplete, and error intentionally receive 0 penalty points.
  } else if (signatureStatus === "invalid") {
    rawEvidence.push({
      id: "invalid_signature",
      correlatedGroup: "signature",
      signal: "Invalid Digital Signature",
      strength: "moderate",
      rawPoints: 15,
      description: "Embedded Authenticode signature failed verification.",
    });
  } else if (signatureStatus === "valid") {
    // Contextual evidence only: 0 risk-score reduction so a signature never dilutes risk signals.
    rawEvidence.push({
      id: "valid_signature",
      correlatedGroup: "signature",
      signal: "Valid Digital Signature",
      strength: "moderate",
      rawPoints: 0,
      description: `Valid Authenticode signature${
        signaturePublisher ? ` (${signaturePublisher})` : ""
      }. Contextual evidence only — does not reduce risk score or guarantee safety.`,
    });
  }

  // Note: Unsigned files intentionally receive 0 penalty points.

  const { score: rawTotal, evidence } = applyCorrelatedGroupScoring(rawEvidence);

  // Count distinct positive evidence groups for corroboration gating
  const positiveGroups = new Set(
    evidence.filter((e) => e.appliedPoints > 0).map((e) => e.correlatedGroup)
  );
  const strongSignals = evidence.filter(
    (e) => e.appliedPoints > 0 && (e.strength === "strong" || e.strength === "corroborated")
  );

  // Cap single-category / uncorroborated risk scores so one generic indicator never yields 80-100
  let riskScore = Math.max(0, Math.min(100, rawTotal));
  if (!isKnownMalwareHash) {
    if (positiveGroups.size <= 1 && strongSignals.length === 0) {
      riskScore = Math.min(riskScore, 29);
    } else if (positiveGroups.size <= 1) {
      riskScore = Math.min(riskScore, 45);
    } else if (positiveGroups.size === 2) {
      riskScore = Math.min(riskScore, 74);
    } else {
      riskScore = Math.min(riskScore, 92);
    }
  }

  // Remote-administration / dual-use capability profile detection (never based on filename!)
  const hasRemoteControlProfile =
    networkApis.length > 0 && (inputHookApis.length > 0 || executionApis.length > 0);
  const hasSevereMaliciousCombo =
    isKnownMalwareHash ||
    (injectionApis.length > 0 && (wxSections.length > 0 || antiDebugApis.length > 0));

  const contradictorySignals: string[] = [];

  if (signatureStatus === "valid" && (wxSections.length > 0 || injectionApis.length > 0)) {
    contradictorySignals.push(
      "File carries a valid Authenticode signature yet exhibits strong structural or injection-capable API indicators. A valid signature reduces uncertainty but never overrides corroborated risk signals."
    );
  }
  if (signatureStatus === "invalid" && positiveGroups.size <= 1 && !isKnownMalwareHash) {
    contradictorySignals.push(
      "Digital signature failed verification, but no corroborated malicious static indicators were observed. Review publisher or file integrity before trusting."
    );
  }
  if (input.entropy > 7.2 && positiveGroups.size === 1 && !isKnownMalwareHash) {
    contradictorySignals.push(
      "High entropy appears in isolation without corroborating injection, downloader, or W^X signals. Compression or installers commonly cause high entropy alone."
    );
  }

  let detectionStatus: DetectionStatus = "no_suspicious_indicators";
  let softwareCategory: SoftwareCategory = "unknown_unclassified";
  let malwareClass: MalwareClass | null = null;
  let displayClassification = "Unknown / No Strong Indicators";
  let confidence = 0.35;
  let summary =
    "No suspicious static indicators were detected. Static analysis alone cannot guarantee safety.";
  let classificationRationale =
    "No corroborated malicious static indicators were detected. Absence of indicators does not prove a file is benign.";

  if (input.parseStatus === "incomplete") {
    detectionStatus = "incomplete";
    softwareCategory = "unknown_unclassified";
    displayClassification = "Incomplete Analysis";
    confidence = 0.2;
    summary =
      "PE signature matched but full static parsing was incomplete. Treat result as inconclusive.";
    classificationRationale =
      "Static parsing ended prematurely due to malformed or truncated PE structures.";
  } else if (isKnownMalwareHash) {
    detectionStatus = "known_malware_detected";
    softwareCategory = "unknown_unclassified";
    malwareClass = input.knownMalwareFamily ?? null;
    displayClassification = input.knownMalwareFamily
      ? `Known Malware (${input.knownMalwareFamily.replace(/_/g, " ")})`
      : "Known Malware (Hash Match — Unclassified Family)";
    confidence = 0.95;
    summary = "SHA-256 hash matched a confirmed malicious indicator.";
    classificationRationale = input.knownMalwareFamily
      ? "SHA-256 matched a confirmed malicious hash associated with this malware family."
      : "SHA-256 matched a confirmed malicious hash; no specific family label was provided by the threat-intel source.";
  } else if (hasRemoteControlProfile && !hasSevereMaliciousCombo && signatureStatus === "valid") {
    detectionStatus = "dual_use";
    softwareCategory = "remote_administration";
    malwareClass = null;
    displayClassification = "Dual-Use / Remote Administration (Signed)";
    riskScore = Math.min(riskScore, 35);
    confidence = 0.55;
    summary =
      "Exhibits remote-administration capabilities with a valid digital signature and no corroborated injection indicators. Not classified as a Trojan from capability alone.";
    classificationRationale =
      "Remote-control capability (network + input/execution APIs) overlaps with legitimate RMM tools. Valid signature and absence of corroborated injection/W^X indicators prevent a Trojan verdict.";
  } else if (
    hasRemoteControlProfile &&
    !hasSevereMaliciousCombo &&
    wxSections.length === 0 &&
    downloaderApis.length === 0 &&
    riskScore < 40
  ) {
    detectionStatus = "dual_use";
    softwareCategory = "dual_use_utility";
    malwareClass = null;
    displayClassification = "Dual-Use / Unverified Remote Tool";
    confidence = 0.45;
    summary =
      "Exhibits remote-access/control capabilities without corroborated destructive or injection evidence. Publisher identity could not be verified; review before trusting.";
    classificationRationale =
      "Network combined with input-hook or execution APIs indicates remote-control capability, but there is insufficient corroborating evidence to classify it as malware. Unsigned status alone does not trigger a malware verdict.";
  } else if (riskScore >= 40) {
    detectionStatus = "suspicious";
    softwareCategory = "unknown_unclassified";

    if (cryptoApis.length > 0 && input.entropy > 7.2) {
      malwareClass = "ransomware";
      displayClassification = "Suspicious (Ransomware-like Indicators)";
      confidence = Math.min(0.45 + positiveGroups.size * 0.1, 0.78);
      classificationRationale =
        "Corroborated cryptographic API imports alongside high overall entropy (> 7.2) resemble packed/encrypting behavior.";
    } else if ((hasRemoteControlProfile || networkApis.length > 0) && hasSevereMaliciousCombo) {
      malwareClass = "remote_access_trojan";
      displayClassification = "Suspicious (RAT-like Indicators)";
      confidence = Math.min(0.48 + positiveGroups.size * 0.1, 0.8);
      classificationRationale =
        "Network capability combined with corroborated injection and W^X/anti-debug signals aligns with RAT-like characteristics.";
    } else if (downloaderApis.length > 0 && executionApis.length > 0) {
      malwareClass = "dropper";
      displayClassification = "Suspicious (Dropper / Downloader-like Indicators)";
      confidence = Math.min(0.44 + positiveGroups.size * 0.08, 0.74);
      classificationRationale =
        "Imports both payload-download APIs and process-execution APIs alongside additional corroborated risk signals.";
    } else if (injectionApis.length > 0 && memoryApis.length > 0) {
      malwareClass = "trojan";
      displayClassification = "Suspicious (Injection / Trojan-like Indicators)";
      confidence = Math.min(0.45 + positiveGroups.size * 0.1, 0.76);
      classificationRationale =
        "Corroborated remote-thread injection and memory-manipulation APIs indicate potential code-injection capability.";
    } else if (downloaderApis.length > 0) {
      malwareClass = "downloader";
      displayClassification = "Suspicious (Downloader-like Indicators)";
      confidence = Math.min(0.42 + positiveGroups.size * 0.08, 0.72);
      classificationRationale =
        "Imports URL/payload download APIs combined with other corroborated static indicators.";
    } else if (
      networkApis.length > 0 &&
      executionApis.length > 0 &&
      inputHookApis.length === 0 &&
      antiDebugApis.length > 0 &&
      riskScore >= 40
    ) {
      malwareClass = "backdoor";
      displayClassification = "Suspicious (Backdoor-like Indicators)";
      confidence = Math.min(0.42 + positiveGroups.size * 0.08, 0.7);
      classificationRationale =
        "Network, process-execution, and anti-debugging indicators together suggest potential command-and-control or backdoor capability.";
    } else if (inputHookApis.length > 0 && !hasRemoteControlProfile) {
      malwareClass = "spyware";
      displayClassification = "Suspicious (Input-Hooking / Spyware-like Indicators)";
      confidence = Math.min(0.4 + positiveGroups.size * 0.08, 0.7);
      classificationRationale =
        "Input-capture/hooking APIs combined with other static indicators resemble spyware behavior.";
    } else {
      malwareClass = null;
      displayClassification = "Suspicious (Unclassified)";
      confidence = 0.42;
      classificationRationale =
        "Multiple static indicators exceeded the suspicious threshold, but do not uniquely match a specific malware category statically.";
    }

    summary = `Corroborated static indicators raised risk score to ${riskScore}/100. Static heuristics do not confirm malware; isolated dynamic review is recommended.`;
  } else if (reputation === "trusted") {
    detectionStatus = "no_suspicious_indicators";
    softwareCategory = "legitimate_software";
    displayClassification = "No Suspicious Indicators (Trusted Reputation)";
    confidence = 0.6;
    summary =
      "Trusted reputation with minimal static risk signals. Still not a guarantee of safety.";
    classificationRationale =
      "Explicit trusted reputation and minimal static risk signals were observed. Static inspection alone cannot prove absence of malice.";
  } else if (positiveGroups.size > 0) {
    detectionStatus = "unknown";
    softwareCategory = "unknown_unclassified";
    displayClassification = "Low-Signal / Unknown";
    confidence = 0.35;
    summary =
      "Minor or isolated static signals were observed, which are insufficient to classify as malicious or benign.";
    classificationRationale = `Observed ${positiveGroups.size} evidence group(s) with insufficient corroboration to assign a malware class.`;
  }

  return {
    engineVersion: "evidence-v2",
    detectionStatus,
    softwareCategory,
    malwareClass,
    displayClassification,
    riskScore,
    confidence: Number(confidence.toFixed(2)),
    confidenceLevel: confidenceLevelFromValue(confidence),
    confidenceType: "estimated_heuristic",
    confidenceNote:
      "Qualitative/estimated heuristic confidence based on static evidence strength; not a statistically calibrated ML probability.",
    severity: severityFromRisk(detectionStatus, riskScore),
    summary,
    classificationRationale,
    contradictorySignals,
    evidence: evidence.sort((a, b) => Math.abs(b.appliedPoints) - Math.abs(a.appliedPoints)),
  };
}

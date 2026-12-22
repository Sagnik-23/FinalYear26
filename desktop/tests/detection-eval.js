import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, "..");

const { evaluateThreatEvidence } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "threatScoring.js")).href
);
const { scanLocalFile } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "agentWorker.js")).href
);

/**
 * Phase 2.5 — Repeatable Detection Evaluation Framework
 *
 * Strictly separates:
 *   1. Synthetic labeled scoring profiles (unit/regression ground truth)
 *   2. Real harmless Windows system PE files (read-only smoke check, if accessible)
 *   3. Confirmed live malware samples (0 available — NEVER fabricated)
 */

const base = () => ({
  parseStatus: "complete",
  entropy: 5.5,
  isPacked: false,
  sections: [{ name: ".text", entropy: 5.8, isExecutable: true, isWritable: false }],
  imports: [{ dllName: "KERNEL32.dll", functionName: "GetTickCount", isSuspicious: 0 }],
  indicators: [],
});

const SYNTHETIC_CASES = [
  // Benign / legitimate profiles (expected: not flagged as suspicious/known_malware)
  { id: "benign_standard", group: "legitimate", expectedFlagged: false, expectedStatus: "no_suspicious_indicators", input: base() },
  {
    id: "benign_signed",
    group: "legitimate",
    expectedFlagged: false,
    expectedStatus: "no_suspicious_indicators",
    input: { ...base(), signature: { status: "valid", publisher: "Trusted Vendor" } },
  },
  {
    id: "benign_unsigned",
    group: "legitimate",
    expectedFlagged: false,
    expectedStatus: "no_suspicious_indicators",
    input: { ...base(), signature: { status: "unsigned" } },
  },
  {
    id: "high_entropy_only",
    group: "legitimate",
    expectedFlagged: false,
    expectedStatus: "unknown",
    input: {
      ...base(),
      entropy: 7.7,
      isPacked: true,
      sections: [{ name: ".rsrc", entropy: 7.8, isExecutable: false, isWritable: false }],
    },
  },
  {
    id: "single_memory_api_jit",
    group: "legitimate",
    expectedFlagged: false,
    expectedStatus: "unknown",
    input: {
      ...base(),
      imports: [{ dllName: "KERNEL32.dll", functionName: "VirtualAlloc", isSuspicious: 1 }],
    },
  },
  {
    id: "isolated_wx_section",
    group: "legitimate",
    expectedFlagged: false,
    expectedStatus: "unknown",
    input: {
      ...base(),
      sections: [{ name: ".text", entropy: 5.9, isExecutable: true, isWritable: true }],
    },
  },

  // Dual-use / RMM profiles (expected: dual_use, NOT Trojan)
  {
    id: "rmm_signed_profile",
    group: "dual_use",
    expectedFlagged: false,
    expectedStatus: "dual_use",
    input: {
      ...base(),
      imports: [
        { dllName: "WS2_32.dll", functionName: "connect", isSuspicious: 1 },
        { dllName: "USER32.dll", functionName: "SetWindowsHookExW", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "CreateProcessW", isSuspicious: 1 },
      ],
      signature: { status: "valid", publisher: "Remote Support Vendor" },
    },
  },
  {
    id: "rmm_unsigned_profile",
    group: "dual_use",
    expectedFlagged: false,
    expectedStatus: "dual_use",
    input: {
      ...base(),
      imports: [
        { dllName: "WS2_32.dll", functionName: "connect", isSuspicious: 1 },
        { dllName: "USER32.dll", functionName: "GetAsyncKeyState", isSuspicious: 1 },
      ],
      signature: { status: "unsigned" },
    },
  },

  // Edge / malformed profiles (expected: not flagged)
  {
    id: "invalid_non_pe",
    group: "edge",
    expectedFlagged: false,
    expectedStatus: "unknown",
    input: { ...base(), parseStatus: "invalid" },
  },
  {
    id: "incomplete_parse",
    group: "edge",
    expectedFlagged: false,
    expectedStatus: "incomplete",
    input: { ...base(), parseStatus: "incomplete" },
  },

  // Synthetic suspicious / corroborated malicious profiles (expected: flagged)
  {
    id: "known_hash_unclassified",
    group: "synthetic_malicious",
    expectedFlagged: true,
    expectedStatus: "known_malware_detected",
    input: {
      ...base(),
      sha256: "11".repeat(32),
      knownMalwareHashes: new Set(["11".repeat(32)]),
    },
  },
  {
    id: "ransomware_corroborated",
    group: "synthetic_malicious",
    expectedFlagged: true,
    expectedStatus: "suspicious",
    expectedClass: "ransomware",
    input: {
      ...base(),
      entropy: 7.7,
      isPacked: true,
      sections: [{ name: ".data", entropy: 7.8, isExecutable: true, isWritable: true }],
      imports: [{ dllName: "ADVAPI32.dll", functionName: "CryptEncrypt", isSuspicious: 1 }],
    },
  },
  {
    id: "rat_corroborated_signed_conflict",
    group: "synthetic_malicious",
    expectedFlagged: true,
    expectedStatus: "suspicious",
    expectedClass: "remote_access_trojan",
    input: {
      ...base(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "KERNEL32.dll", functionName: "CreateRemoteThread", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "WriteProcessMemory", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "IsDebuggerPresent", isSuspicious: 1 },
        { dllName: "WS2_32.dll", functionName: "connect", isSuspicious: 1 },
      ],
      signature: { status: "valid", publisher: "Compromised Publisher" },
    },
  },
  {
    id: "trojan_injection_corroborated",
    group: "synthetic_malicious",
    expectedFlagged: true,
    expectedStatus: "suspicious",
    expectedClass: "trojan",
    input: {
      ...base(),
      sections: [{ name: ".text", entropy: 6.3, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "KERNEL32.dll", functionName: "CreateRemoteThread", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "WriteProcessMemory", isSuspicious: 1 },
      ],
    },
  },
  {
    id: "dropper_corroborated",
    group: "synthetic_malicious",
    expectedFlagged: true,
    expectedStatus: "suspicious",
    expectedClass: "dropper",
    input: {
      ...base(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "URLMON.dll", functionName: "URLDownloadToFileW", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "CreateProcessW", isSuspicious: 1 },
      ],
    },
  },
  {
    id: "downloader_corroborated",
    group: "synthetic_malicious",
    expectedFlagged: true,
    expectedStatus: "suspicious",
    expectedClass: "downloader",
    input: {
      ...base(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [{ dllName: "URLMON.dll", functionName: "URLDownloadToFileA", isSuspicious: 1 }],
    },
  },
  {
    id: "backdoor_corroborated",
    group: "synthetic_malicious",
    expectedFlagged: true,
    expectedStatus: "suspicious",
    expectedClass: "backdoor",
    input: {
      ...base(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "WS2_32.dll", functionName: "connect", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "WinExec", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "IsDebuggerPresent", isSuspicious: 1 },
      ],
    },
  },
  {
    id: "spyware_corroborated",
    group: "synthetic_malicious",
    expectedFlagged: true,
    expectedStatus: "suspicious",
    expectedClass: "spyware",
    input: {
      ...base(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "USER32.dll", functionName: "SetWindowsHookExA", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "VirtualAlloc", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "IsDebuggerPresent", isSuspicious: 1 },
      ],
    },
  },
];

let tp = 0;
let fp = 0;
let tn = 0;
let fn = 0;
let statusMatches = 0;
let classMatches = 0;
let classExpected = 0;

const groupStats = {};
const riskScores = [];

console.log("=== PE Guardian Phase 2.5 Detection Evaluation (evidence-v2) ===\n");
console.log("1) Synthetic Labeled Profiles (NOT real malware recall):");

for (const tc of SYNTHETIC_CASES) {
  const res = evaluateThreatEvidence(tc.input);
  const flagged =
    res.detectionStatus === "suspicious" || res.detectionStatus === "known_malware_detected";
  riskScores.push(res.riskScore);

  if (tc.expectedFlagged && flagged) tp++;
  else if (!tc.expectedFlagged && flagged) fp++;
  else if (!tc.expectedFlagged && !flagged) tn++;
  else fn++;

  if (res.detectionStatus === tc.expectedStatus) statusMatches++;
  if (tc.expectedClass) {
    classExpected++;
    if (res.malwareClass === tc.expectedClass) classMatches++;
  }

  groupStats[tc.group] = groupStats[tc.group] || { count: 0, flagged: 0, minScore: 100, maxScore: 0 };
  groupStats[tc.group].count++;
  if (flagged) groupStats[tc.group].flagged++;
  groupStats[tc.group].minScore = Math.min(groupStats[tc.group].minScore, res.riskScore);
  groupStats[tc.group].maxScore = Math.max(groupStats[tc.group].maxScore, res.riskScore);

  console.log(
    `  - ${tc.id.padEnd(36)} status=${res.detectionStatus.padEnd(24)} class=${String(
      res.malwareClass ?? "none"
    ).padEnd(20)} risk=${String(res.riskScore).padStart(3)} conf=${res.confidenceLevel}`
  );
}

const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

console.log("\nGroup Summary:");
for (const [group, st] of Object.entries(groupStats)) {
  console.log(
    `  - ${group.padEnd(20)} total=${st.count} flagged=${st.flagged} riskRange=[${st.minScore}, ${st.maxScore}]`
  );
}

console.log("\nSynthetic Confusion Matrix (Flagged = suspicious | known_malware_detected):");
console.log(`  TP=${tp}  FP=${fp}`);
console.log(`  FN=${fn}  TN=${tn}`);
console.log(
  `  Precision=${(precision * 100).toFixed(1)}%  Recall=${(recall * 100).toFixed(1)}%  F1=${(
    f1 * 100
  ).toFixed(1)}%`
);
console.log(`  Status exact matches: ${statusMatches}/${SYNTHETIC_CASES.length}`);
console.log(`  Malware class exact matches (synthetic): ${classMatches}/${classExpected}`);

// 2) Read-only harmless Windows system PE check (if available)
const winDir = process.env.WINDIR || "C:\\Windows";
const candidates = [
  path.join(winDir, "System32", "notepad.exe"),
  path.join(winDir, "System32", "cmd.exe"),
  path.join(winDir, "System32", "calc.exe"),
];

console.log("\n2) Harmless Windows System PE Smoke Check (read-only, never executed):");
let sysTested = 0;
let sysFlagged = 0;
for (const exePath of candidates) {
  if (!fs.existsSync(exePath)) continue;
  sysTested++;
  const report = await scanLocalFile({
    type: "scan",
    authToken: "eval-token",
    requestId: `eval-${sysTested}`,
    scanId: `eval-${sysTested}`,
    samplePath: exePath,
    originalFilename: path.basename(exePath),
  });
  const v2 = report.threatAssessmentV2;
  const flagged =
    v2?.detectionStatus === "suspicious" || v2?.detectionStatus === "known_malware_detected";
  if (flagged) sysFlagged++;
  console.log(
    `  - ${path.basename(exePath).padEnd(16)} status=${v2?.detectionStatus ?? "none"} risk=${
      v2?.riskScore ?? "N/A"
    } category=${v2?.softwareCategory ?? "none"} flagged=${flagged}`
  );
}
if (sysTested === 0) {
  console.log("  (No Windows system binaries accessible in this environment.)");
} else {
  console.log(`  System PE false-positive count: ${sysFlagged}/${sysTested}`);
}

console.log("\n3) Confirmed Live Malware Samples:");
console.log("  0 confirmed live malware samples available (do not claim comprehensive malware recall).");

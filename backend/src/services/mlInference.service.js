import { ENTROPY_THRESHOLDS } from "../utils/peParser.js";

/**
 * Static Feature Vector Builder & Rule-Based Classification Engine (heuristic-v1)
 *
 * IMPORTANT: This module does NOT run a trained machine learning model or real SHAP
 * TreeExplainer. It computes an EMBER-inspired numeric feature summary and applies
 * deterministic heuristic rules to produce class scores and local rule attributions.
 *
 * Phase 2 will replace `classifyAndExplain` with a real Python FastAPI ML microservice
 * trained on labeled PE datasets (e.g., EMBER / BODMAS) with genuine TreeExplainer SHAP.
 */

export const INFERENCE_ENGINE = "heuristic-v1";
export const MALWARE_FAMILIES = ["Benign", "Ransomware", "Trojan", "Spyware", "Worm", "Backdoor"];

/**
 * Build numeric EMBER-aligned feature vector from parsed PE metadata.
 */
export const extractFeatureVector = (peData, fileSize) => {
  const sections = peData.sections || [];
  const imports = peData.imports || [];
  const safeEntropy = Number.isFinite(peData.entropy) ? peData.entropy : 0;

  // Section statistics
  const entropies = sections.map((s) => (Number.isFinite(s.entropy) ? s.entropy : 0));
  const avgEntropy =
    entropies.length > 0 ? entropies.reduce((a, b) => a + b, 0) / entropies.length : safeEntropy;
  const maxEntropy = entropies.length > 0 ? Math.max(...entropies) : safeEntropy;
  const totalVirtualSize = sections.reduce((a, s) => a + (Number(s.virtualSize) || 0), 0);
  const totalRawSize = sections.reduce((a, s) => a + (Number(s.rawSize) || 0), 0);
  const rawToVirtualRatio = totalVirtualSize > 0 ? totalRawSize / totalVirtualSize : 1.0;

  // Security / evasion indicators
  const wxSectionsCount = sections.filter((s) => s.isExecutable && s.isWritable).length;
  const suspiciousImportsCount = imports.filter((i) => i.isSuspicious === 1).length;

  // Import categories
  const memoryApis = imports.filter((i) =>
    /VirtualAlloc|VirtualProtect|WriteProcessMemory/i.test(i.functionName)
  ).length;
  const injectionApis = imports.filter((i) =>
    /CreateRemoteThread|QueueUserAPC|SetThreadContext|NtCreateThread/i.test(i.functionName)
  ).length;
  const executionApis = imports.filter((i) =>
    /WinExec|ShellExecute|CreateProcess/i.test(i.functionName)
  ).length;
  const networkApis = imports.filter((i) =>
    /InternetOpen|URLDownload|connect|WSA/i.test(i.functionName)
  ).length;
  const cryptoApis = imports.filter((i) =>
    /CryptEncrypt|CryptDecrypt|CryptGenKey/i.test(i.functionName)
  ).length;
  const antiDebugApis = imports.filter((i) =>
    /IsDebuggerPresent|CheckRemoteDebugger|NtQueryInformationProcess/i.test(i.functionName)
  ).length;
  const keylogApis = imports.filter((i) =>
    /SetWindowsHookEx|GetAsyncKeyState|GetKeyState/i.test(i.functionName)
  ).length;

  return {
    file_size_kb: Number(((Number(fileSize) || 0) / 1024).toFixed(2)),
    overall_entropy: Number(safeEntropy.toFixed(2)),
    avg_section_entropy: Number(avgEntropy.toFixed(2)),
    max_section_entropy: Number(maxEntropy.toFixed(2)),
    num_sections: sections.length,
    raw_to_virtual_ratio: Number(rawToVirtualRatio.toFixed(3)),
    wx_sections_count: wxSectionsCount,
    total_imports: imports.length,
    suspicious_imports_count: suspiciousImportsCount,
    memory_manipulation_apis: memoryApis,
    thread_injection_apis: injectionApis,
    process_execution_apis: executionApis,
    network_connection_apis: networkApis,
    cryptography_apis: cryptoApis,
    anti_debugging_apis: antiDebugApis,
    keylogging_apis: keylogApis,
    is_64bit: peData.is64Bit ? 1 : 0,
    has_high_entropy: safeEntropy > ENTROPY_THRESHOLDS.HIGH_OVERALL ? 1 : 0,
  };
};

/**
 * Deterministic rule-based classification & feature attribution (heuristic-v1).
 */
export const classifyAndExplain = (features) => {
  const shapContributions = [];

  // Overall Entropy attribution
  if (features.overall_entropy > ENTROPY_THRESHOLDS.HIGH_OVERALL) {
    const impact = Number(((features.overall_entropy - 7.0) * 0.38).toFixed(3));
    shapContributions.push({
      feature: "overall_entropy",
      label: "Shannon Entropy Level",
      value: `${features.overall_entropy} / 8.0`,
      impact,
      direction: "malicious",
      description: "High byte randomness indicates a likely packed or encrypted payload.",
    });
  } else {
    shapContributions.push({
      feature: "overall_entropy",
      label: "Shannon Entropy Level",
      value: `${features.overall_entropy} / 8.0`,
      impact: -0.18,
      direction: "benign",
      description: "Byte distribution falls within typical range for standard compiled code.",
    });
  }

  // W^X Violations attribution
  if (features.wx_sections_count > 0) {
    shapContributions.push({
      feature: "wx_sections_count",
      label: "Writable & Executable Sections (W^X)",
      value: `${features.wx_sections_count} sections`,
      impact: 0.32,
      direction: "malicious",
      description: "Self-modifying section headers commonly used for unpacking stubs or shellcode.",
    });
  }

  // Thread Injection APIs attribution
  if (features.thread_injection_apis > 0) {
    shapContributions.push({
      feature: "thread_injection_apis",
      label: "Process Injection APIs",
      value: `${features.thread_injection_apis} imports`,
      impact: 0.35,
      direction: "malicious",
      description: "Win32 remote thread or APC injection APIs detected.",
    });
  }

  // Crypto APIs attribution (previously missing despite driving Ransomware heuristic)
  if (features.cryptography_apis > 0) {
    shapContributions.push({
      feature: "cryptography_apis",
      label: "Cryptography APIs",
      value: `${features.cryptography_apis} imports`,
      impact: features.overall_entropy > ENTROPY_THRESHOLDS.HIGH_OVERALL ? 0.28 : 0.08,
      direction: "malicious",
      description: "Imports encryption/key-generation APIs (higher risk when combined with high entropy).",
    });
  }

  // Network & Execution APIs attribution
  if (features.network_connection_apis > 0) {
    shapContributions.push({
      feature: "network_connection_apis",
      label: "Network / Download APIs",
      value: `${features.network_connection_apis} imports`,
      impact: Number(Math.min(features.network_connection_apis * 0.07, 0.24).toFixed(3)),
      direction: "malicious",
      description: "Imports networking or downloader APIs that may enable C2 or payload retrieval.",
    });
  }

  if (features.keylogging_apis > 0) {
    shapContributions.push({
      feature: "keylogging_apis",
      label: "Input Hooking / Keylogging APIs",
      value: `${features.keylogging_apis} imports`,
      impact: 0.2,
      direction: "malicious",
      description: "Imports keyboard state or window-hooking APIs associated with spyware.",
    });
  }

  // Suspicious Imports summary attribution
  if (features.suspicious_imports_count > 0) {
    const impact = Number(Math.min(features.suspicious_imports_count * 0.08, 0.45).toFixed(3));
    shapContributions.push({
      feature: "suspicious_imports_count",
      label: "Sensitive Win32 APIs",
      value: `${features.suspicious_imports_count} functions`,
      impact,
      direction: "malicious",
      description: "Imported sensitive APIs associated with memory manipulation, evasion, or persistence.",
    });
  } else {
    shapContributions.push({
      feature: "suspicious_imports_count",
      label: "Standard API Profile",
      value: "0 flagged APIs",
      impact: -0.15,
      direction: "benign",
      description: "No APIs from the static watchlist were detected.",
    });
  }

  // Anti-Debugging attribution
  if (features.anti_debugging_apis > 0) {
    shapContributions.push({
      feature: "anti_debugging_apis",
      label: "Anti-Analysis / Debug Evasion",
      value: `${features.anti_debugging_apis} checks`,
      impact: 0.16,
      direction: "malicious",
      description: "Imports debugger-detection APIs (also present in some legitimate software).",
    });
  }

  // Reduced false-positive trigger: require strong composite signal rather than a single benign-common API
  const hasStrongSignal =
    Boolean(features.has_high_entropy) ||
    features.wx_sections_count > 0 ||
    features.thread_injection_apis > 0 ||
    features.suspicious_imports_count >= 3 ||
    (features.cryptography_apis > 0 && features.overall_entropy > 6.8) ||
    (features.network_connection_apis > 0 && features.process_execution_apis > 0);

  let rawScores = {
    Benign: 0.85,
    Ransomware: 0.03,
    Trojan: 0.04,
    Spyware: 0.03,
    Worm: 0.02,
    Backdoor: 0.03,
  };

  if (hasStrongSignal) {
    if (features.cryptography_apis > 0 && features.overall_entropy > 7.2) {
      rawScores = { Benign: 0.04, Ransomware: 0.72, Trojan: 0.14, Backdoor: 0.06, Spyware: 0.02, Worm: 0.02 };
    } else if (features.thread_injection_apis > 0 || features.memory_manipulation_apis >= 2) {
      rawScores = { Benign: 0.04, Trojan: 0.65, Backdoor: 0.2, Spyware: 0.08, Ransomware: 0.02, Worm: 0.01 };
    } else if (features.keylogging_apis > 0) {
      rawScores = { Benign: 0.05, Spyware: 0.62, Trojan: 0.2, Backdoor: 0.09, Ransomware: 0.02, Worm: 0.02 };
    } else if (features.network_connection_apis > 0 && features.process_execution_apis > 0) {
      rawScores = { Benign: 0.04, Backdoor: 0.58, Trojan: 0.22, Spyware: 0.1, Worm: 0.04, Ransomware: 0.02 };
    } else {
      rawScores = { Benign: 0.08, Trojan: 0.43, Spyware: 0.23, Backdoor: 0.15, Ransomware: 0.08, Worm: 0.03 };
    }
  } else if (features.suspicious_imports_count > 0) {
    // Soft elevation without forcing immediate malware classification on 1-2 common APIs
    rawScores = { Benign: 0.66, Trojan: 0.12, Spyware: 0.08, Backdoor: 0.07, Ransomware: 0.04, Worm: 0.03 };
  }

  const rawSum = MALWARE_FAMILIES.reduce((sum, family) => sum + rawScores[family], 0);
  const probabilities = {};
  for (const family of MALWARE_FAMILIES) {
    probabilities[family] = Number((rawScores[family] / rawSum).toFixed(3));
  }

  let predictedFamily = "Benign";
  let maxProb = probabilities.Benign;
  for (const [family, prob] of Object.entries(probabilities)) {
    if (prob > maxProb) {
      maxProb = prob;
      predictedFamily = family;
    }
  }

  return {
    predictedFamily,
    confidence: maxProb,
    probabilities,
    shapContributions: shapContributions.sort((a, b) => Math.abs(b.impact) - Math.abs(a.impact)),
    engineType: INFERENCE_ENGINE,
    isTrainedModel: false,
    explainabilityMethod: "rule-based-attribution",
  };
};

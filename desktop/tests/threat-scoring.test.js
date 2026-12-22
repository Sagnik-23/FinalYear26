import { describe, it } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, "..");

const { evaluateThreatEvidence } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "threatScoring.js")).href
);

const baseInput = () => ({
  parseStatus: "complete",
  entropy: 5.5,
  isPacked: false,
  sections: [{ name: ".text", entropy: 5.8, isExecutable: true, isWritable: false }],
  imports: [{ dllName: "KERNEL32.dll", functionName: "GetTickCount", isSuspicious: 0 }],
  indicators: [],
});

describe("Evidence-based threat scoring & taxonomy (evidence-v2)", () => {
  it("flags confirmed known-malware hash match as critical without inventing a family", () => {
    const hash = "deadbeef".repeat(8);
    const res = evaluateThreatEvidence({
      ...baseInput(),
      sha256: hash,
      knownMalwareHashes: new Set([hash]),
    });
    assert.equal(res.detectionStatus, "known_malware_detected");
    assert.equal(res.malwareClass, null);
    assert.equal(res.severity, "critical");
    assert.ok(res.riskScore >= 90);
    assert.equal(res.confidenceType, "estimated_heuristic");
    assert.equal(res.confidenceLevel, "high");
    assert.ok(res.classificationRationale.length > 0);
  });

  it("preserves explicit malware family when supplied by threat intel", () => {
    const hash = "cafebabe".repeat(8);
    const res = evaluateThreatEvidence({
      ...baseInput(),
      sha256: hash,
      knownMalwareHashes: new Set([hash]),
      knownMalwareFamily: "ransomware",
    });
    assert.equal(res.malwareClass, "ransomware");
    assert.match(res.displayClassification, /ransomware/i);
  });

  it("differentiates dropper, downloader, and backdoor from generic trojan", () => {
    const dropper = evaluateThreatEvidence({
      ...baseInput(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "URLMON.dll", functionName: "URLDownloadToFileW", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "CreateProcessW", isSuspicious: 1 },
      ],
    });
    assert.equal(dropper.detectionStatus, "suspicious");
    assert.equal(dropper.malwareClass, "dropper");

    const downloader = evaluateThreatEvidence({
      ...baseInput(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [{ dllName: "URLMON.dll", functionName: "URLDownloadToFileA", isSuspicious: 1 }],
    });
    assert.equal(downloader.detectionStatus, "suspicious");
    assert.equal(downloader.malwareClass, "downloader");

    const backdoor = evaluateThreatEvidence({
      ...baseInput(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "WS2_32.dll", functionName: "connect", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "WinExec", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "IsDebuggerPresent", isSuspicious: 1 },
      ],
    });
    assert.equal(backdoor.detectionStatus, "suspicious");
    assert.equal(backdoor.malwareClass, "backdoor");
  });

  it("reports contradictory signals when valid signature conflicts with strong risk indicators", () => {
    const res = evaluateThreatEvidence({
      ...baseInput(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "KERNEL32.dll", functionName: "CreateRemoteThread", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "WriteProcessMemory", isSuspicious: 1 },
      ],
      signature: { status: "valid", publisher: "Example Corp" },
    });
    assert.ok(Array.isArray(res.contradictorySignals));
    assert.ok(res.contradictorySignals.length >= 1);
    assert.match(res.contradictorySignals[0], /valid authenticode signature/i);
  });

  it("does not guarantee safety for harmless PE files", () => {
    const res = evaluateThreatEvidence(baseInput());
    assert.equal(res.detectionStatus, "no_suspicious_indicators");
    assert.equal(res.riskScore, 0);
    assert.match(res.summary, /cannot guarantee safety/i);
  });

  it("caps high entropy alone to a low uncorroborated risk score", () => {
    const res = evaluateThreatEvidence({
      ...baseInput(),
      entropy: 7.7,
      isPacked: true,
      sections: [{ name: ".packed", entropy: 7.8, isExecutable: true, isWritable: false }],
    });
    assert.ok(res.riskScore <= 29, `Expected capped score <= 29, got ${res.riskScore}`);
    assert.notEqual(res.detectionStatus, "suspicious");
  });

  it("caps isolated W^X section without corroboration", () => {
    const res = evaluateThreatEvidence({
      ...baseInput(),
      sections: [{ name: ".text", entropy: 5.8, isExecutable: true, isWritable: true }],
    });
    assert.ok(res.riskScore <= 45, `Expected capped score <= 45, got ${res.riskScore}`);
  });

  it("does not penalize unsigned legitimate executables", () => {
    const res = evaluateThreatEvidence({
      ...baseInput(),
      signature: { status: "unsigned" },
    });
    assert.equal(res.riskScore, 0);
    assert.equal(res.detectionStatus, "no_suspicious_indicators");
  });

  it("classifies signed remote-administration / RMM profile as dual_use, NOT Trojan", () => {
    const res = evaluateThreatEvidence({
      ...baseInput(),
      imports: [
        { dllName: "WS2_32.dll", functionName: "connect", isSuspicious: 1 },
        { dllName: "USER32.dll", functionName: "SetWindowsHookExW", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "CreateProcessW", isSuspicious: 1 },
      ],
      signature: { status: "valid", publisher: "Example Remote Support Inc." },
    });
    assert.equal(res.detectionStatus, "dual_use");
    assert.equal(res.softwareCategory, "remote_administration");
    assert.equal(res.malwareClass, null);
    assert.ok(res.riskScore <= 35);
  });

  it("classifies unsigned uncorroborated remote tool as dual_use_utility", () => {
    const res = evaluateThreatEvidence({
      ...baseInput(),
      imports: [
        { dllName: "WS2_32.dll", functionName: "connect", isSuspicious: 1 },
        { dllName: "USER32.dll", functionName: "GetAsyncKeyState", isSuspicious: 1 },
      ],
      signature: { status: "unsigned" },
    });
    assert.equal(res.detectionStatus, "dual_use");
    assert.equal(res.softwareCategory, "dual_use_utility");
    assert.equal(res.malwareClass, null);
  });

  it("escalates conflicting indicators (valid signature + injection + W^X) to suspicious", () => {
    const res = evaluateThreatEvidence({
      ...baseInput(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "KERNEL32.dll", functionName: "CreateRemoteThread", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "WriteProcessMemory", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "IsDebuggerPresent", isSuspicious: 1 },
        { dllName: "WS2_32.dll", functionName: "connect", isSuspicious: 1 },
      ],
      signature: { status: "valid", publisher: "Compromised Cert" },
    });
    assert.equal(res.detectionStatus, "suspicious");
    assert.equal(res.malwareClass, "remote_access_trojan");
    assert.ok(res.riskScore >= 40);
    // Valid signature must never override corroborated malicious evidence
    assert.ok(res.evidence.some((e) => e.id === "valid_signature"));
  });

  it("deduplicates correlated indicators in the same group", () => {
    const res = evaluateThreatEvidence({
      ...baseInput(),
      entropy: 7.7,
      sections: [{ name: ".weird", entropy: 7.9, isExecutable: true, isWritable: false }],
    });
    const packingItems = res.evidence.filter((e) => e.correlatedGroup === "entropy_packing");
    assert.ok(packingItems.length >= 2);
    const fullStrengthCount = packingItems.filter((e) => e.appliedPoints === e.rawPoints).length;
    assert.equal(fullStrengthCount, 1, "Only strongest signal in a correlated group gets full points");
  });

  it("returns unknown for invalid PE and incomplete for partial parses", () => {
    const invalid = evaluateThreatEvidence({ ...baseInput(), parseStatus: "invalid" });
    assert.equal(invalid.detectionStatus, "unknown");
    assert.equal(invalid.riskScore, 0);

    const incomplete = evaluateThreatEvidence({ ...baseInput(), parseStatus: "incomplete" });
    assert.equal(incomplete.detectionStatus, "incomplete");
  });

  it("never exceeds 100 or drops below 0", () => {
    const maxCase = evaluateThreatEvidence({
      ...baseInput(),
      sha256: "a".repeat(64),
      knownMalwareHashes: new Set(["a".repeat(64)]),
      entropy: 7.9,
      sections: [{ name: ".evil", entropy: 7.9, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "KERNEL32.dll", functionName: "CreateRemoteThread", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "WriteProcessMemory", isSuspicious: 1 },
        { dllName: "WININET.dll", functionName: "URLDownloadToFileA", isSuspicious: 1 },
      ],
    });
    assert.ok(maxCase.riskScore <= 100 && maxCase.riskScore >= 0);
  });

  it("integrates Authenticode signatureAssessment without diluting risk or auto-clearing files", () => {
    const makeSig = (overrides) => ({
      signaturePresent: true,
      cryptographicStatus: "valid",
      trustStatus: "trusted",
      publisherName: "Example Publisher",
      certificateSubject: "CN=Example Publisher",
      certificateIssuer: "CN=Example CA",
      certificateThumbprint: "AABBCCDD",
      validFrom: "2025-01-01T00:00:00.000Z",
      validTo: "2027-01-01T00:00:00.000Z",
      timestampPresent: true,
      timestampStatus: "present_valid",
      revocationStatus: "cache_checked_valid",
      verificationMethod: "winverifytrust-cryptquery-v1",
      verificationErrors: [],
      warnings: [],
      ...overrides,
    });

    // 1. Valid+trusted signature on minimal-risk file must NOT classify as legitimate_software
    const minimalSigned = evaluateThreatEvidence({
      ...baseInput(),
      signatureAssessment: makeSig({}),
    });
    assert.equal(minimalSigned.softwareCategory, "unknown_unclassified");
    assert.equal(minimalSigned.riskScore, 0);

    // 2. Valid+trusted signature must NOT reduce risk score of corroborated suspicious binary
    const unsignedSuspicious = evaluateThreatEvidence({
      ...baseInput(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "KERNEL32.dll", functionName: "CreateRemoteThread", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "WriteProcessMemory", isSuspicious: 1 },
      ],
    });
    const signedSuspicious = evaluateThreatEvidence({
      ...baseInput(),
      sections: [{ name: ".text", entropy: 6.2, isExecutable: true, isWritable: true }],
      imports: [
        { dllName: "KERNEL32.dll", functionName: "CreateRemoteThread", isSuspicious: 1 },
        { dllName: "KERNEL32.dll", functionName: "WriteProcessMemory", isSuspicious: 1 },
      ],
      signatureAssessment: makeSig({}),
    });
    assert.equal(signedSuspicious.riskScore, unsignedSuspicious.riskScore);
    assert.ok(signedSuspicious.contradictorySignals.length >= 1);

    // 3. Invalid/modified signature alone adds suspicion (+15) but cannot flag malware alone
    const invalidOnly = evaluateThreatEvidence({
      ...baseInput(),
      signatureAssessment: makeSig({
        cryptographicStatus: "invalid_or_modified",
        trustStatus: "unknown",
        revocationStatus: "unavailable",
      }),
    });
    assert.equal(invalidOnly.riskScore, 15);
    assert.notEqual(invalidOnly.detectionStatus, "suspicious");

    // 4. Expired and untrusted chains add 0 points
    const expired = evaluateThreatEvidence({
      ...baseInput(),
      signatureAssessment: makeSig({ cryptographicStatus: "incomplete", trustStatus: "expired" }),
    });
    assert.equal(expired.riskScore, 0);
    assert.notEqual(expired.detectionStatus, "suspicious");

    const untrusted = evaluateThreatEvidence({
      ...baseInput(),
      signatureAssessment: makeSig({
        cryptographicStatus: "incomplete",
        trustStatus: "untrusted_chain",
      }),
    });
    assert.equal(untrusted.riskScore, 0);
    assert.notEqual(untrusted.detectionStatus, "suspicious");

    // 5. Cache-verified revoked certificate adds strong (+35) signal, capped at <= 45 alone
    const revoked = evaluateThreatEvidence({
      ...baseInput(),
      signatureAssessment: makeSig({
        cryptographicStatus: "incomplete",
        trustStatus: "revoked",
        revocationStatus: "revoked",
      }),
    });
    assert.equal(revoked.riskScore, 35);
  });
});

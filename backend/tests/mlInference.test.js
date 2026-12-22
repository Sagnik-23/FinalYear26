import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  extractFeatureVector,
  classifyAndExplain,
  INFERENCE_ENGINE,
} from "../src/services/mlInference.service.js";

describe("heuristic inference engine (heuristic-v1)", () => {
  it("reports honest metadata that it is not a trained model", () => {
    const features = extractFeatureVector(
      { entropy: 5.2, is64Bit: true, sections: [], imports: [] },
      10240
    );
    assert.equal(features.is_64bit, 1);
    const result = classifyAndExplain(features);
    assert.equal(result.engineType, INFERENCE_ENGINE);
    assert.equal(result.isTrainedModel, false);
    assert.equal(result.explainabilityMethod, "rule-based-attribution");
    assert.equal(result.predictedFamily, "Benign");
  });

  it("does not immediately flag benign binaries with 1 common API", () => {
    const features = extractFeatureVector(
      {
        entropy: 5.8,
        is64Bit: true,
        sections: [{ entropy: 5.9, virtualSize: 4096, rawSize: 4096, isExecutable: true, isWritable: false }],
        imports: [{ functionName: "IsDebuggerPresent", isSuspicious: 1 }],
      },
      20480
    );
    const result = classifyAndExplain(features);
    assert.equal(result.predictedFamily, "Benign");
  });

  it("flags high-entropy crypto binaries as Ransomware with crypto attribution", () => {
    const features = extractFeatureVector(
      {
        entropy: 7.7,
        is64Bit: false,
        sections: [{ entropy: 7.8, virtualSize: 8192, rawSize: 8192, isExecutable: true, isWritable: false }],
        imports: [
          { functionName: "CryptEncrypt", isSuspicious: 1 },
          { functionName: "CryptGenKey", isSuspicious: 1 },
        ],
      },
      30720
    );
    const result = classifyAndExplain(features);
    assert.equal(result.predictedFamily, "Ransomware");
    assert.ok(result.shapContributions.some((c) => c.feature === "cryptography_apis"));
  });

  it("flags thread injection imports as Trojan and keeps probability sum ~1", () => {
    const features = extractFeatureVector(
      {
        entropy: 6.1,
        is64Bit: true,
        sections: [{ entropy: 6.2, virtualSize: 4096, rawSize: 4096, isExecutable: true, isWritable: true }],
        imports: [
          { functionName: "CreateRemoteThread", isSuspicious: 1 },
          { functionName: "WriteProcessMemory", isSuspicious: 1 },
        ],
      },
      16384
    );
    const result = classifyAndExplain(features);
    assert.equal(result.predictedFamily, "Trojan");
    const sum = Object.values(result.probabilities).reduce((a, b) => a + b, 0);
    assert.ok(sum > 0.99 && sum < 1.01, `Expected normalized sum ~1, got ${sum}`);
  });
});

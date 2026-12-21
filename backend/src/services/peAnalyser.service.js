import fs from "fs";
import crypto from "crypto";
import { parsePEBinary, calculateEntropy, ENTROPY_THRESHOLDS } from "../utils/peParser.js";

/*
|--------------------------------------------------------------------------
| PE Analyzer Service
|--------------------------------------------------------------------------
*/

export const computeBufferHashes = (buffer) => ({
  md5: crypto.createHash("md5").update(buffer).digest("hex"),
  sha1: crypto.createHash("sha1").update(buffer).digest("hex"),
  sha256: crypto.createHash("sha256").update(buffer).digest("hex"),
});

/**
 * Analyze an already-loaded PE buffer without re-reading from disk.
 * Never throws on malformed binary structures; falls back to entropy-only metadata.
 */
export const analyzePEBuffer = (buffer, precomputedHashes = null) => {
  const hashes = precomputedHashes || computeBufferHashes(buffer);

  try {
    const parsed = parsePEBinary(buffer);

    return {
      ...hashes,
      entropy: parsed.entropy,
      suspiciousScore: parsed.suspiciousScore,
      isPacked: parsed.isPacked,
      isSuspicious: parsed.isSuspicious,
      is64Bit: parsed.is64Bit,
      hasExports: parsed.hasExports,
      compileTime: parsed.compileTime,
      entryPoint: parsed.entryPoint,
      imageBase: parsed.imageBase,
      subsystem: parsed.subsystem,
      machineType: parsed.machineType,
      sections: parsed.sections,
      imports: parsed.imports,
      indicators: parsed.indicators,
    };
  } catch (error) {
    const overallEntropy = calculateEntropy(buffer);
    const isHighEntropy = overallEntropy > ENTROPY_THRESHOLDS.PACKED_OVERALL;

    return {
      ...hashes,
      entropy: overallEntropy,
      suspiciousScore: isHighEntropy ? 40 : 10,
      isPacked: isHighEntropy,
      isSuspicious: isHighEntropy,
      is64Bit: false,
      hasExports: false,
      compileTime: null,
      entryPoint: "N/A (Raw/Malformed)",
      imageBase: "N/A",
      subsystem: "Unknown (Non-standard PE)",
      machineType: "Raw / Non-PE Executable",
      sections: [
        {
          name: ".raw_data",
          virtualSize: buffer.length,
          rawSize: buffer.length,
          entropy: overallEntropy,
          characteristics: "READ | UNPARSED",
          isExecutable: false,
          isWritable: false,
        },
      ],
      imports: [],
      indicators: [
        {
          type: "parser_warning",
          severity: "low",
          description: `Non-standard PE structure: ${error.message}`,
        },
      ],
    };
  }
};

/**
 * Convenience wrapper for callers supplying a file path.
 */
export const analyzePE = async (filePath) => {
  const buffer = await fs.promises.readFile(filePath);
  return analyzePEBuffer(buffer);
};

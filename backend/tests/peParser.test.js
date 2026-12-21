import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  validatePEBuffer,
  parsePEBinary,
  calculateEntropy,
} from "../src/utils/peParser.js";
import { analyzePEBuffer } from "../src/services/peAnalyser.service.js";

/**
 * Build a harmless synthetic PE32 or PE32+ fixture purely in memory.
 */
const buildSyntheticPE = ({
  is64Bit = true,
  timestamp = Math.floor(Date.UTC(2025, 0, 15) / 1000),
  declaredSections = 1,
  sectionCharacteristics = 0x60000020, // CODE | EXECUTE | READ
  sectionData = Buffer.alloc(128, 0x90),
  dllName = null,
  importNames = [],
} = {}) => {
  const peOffset = 0x40;
  const optSize = is64Bit ? 0xf0 : 0xe0;
  const sectionTableOffset = peOffset + 4 + 20 + optSize;
  const rawSectionOffset = 0x400;
  const sectionVirtualAddr = 0x1000;
  const totalSize = Math.max(rawSectionOffset + sectionData.length, 0x800);
  const buf = Buffer.alloc(totalSize, 0);

  // DOS header
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(peOffset, 0x3c);

  // NT signature
  buf.writeUInt32LE(0x00004550, peOffset);

  // COFF header
  const coff = peOffset + 4;
  buf.writeUInt16LE(is64Bit ? 0x8664 : 0x014c, coff); // Machine
  buf.writeUInt16LE(declaredSections, coff + 2); // NumberOfSections
  buf.writeUInt32LE(timestamp, coff + 4); // TimeDateStamp
  buf.writeUInt16LE(optSize, coff + 16); // SizeOfOptionalHeader

  // Optional header
  const opt = coff + 20;
  buf.writeUInt16LE(is64Bit ? 0x20b : 0x10b, opt); // Magic
  buf.writeUInt32LE(sectionVirtualAddr, opt + 16); // EntryPoint RVA
  if (is64Bit) {
    buf.writeBigUInt64LE(0x140000000n, opt + 24);
    buf.writeUInt16LE(3, opt + 68); // CUI Console
  } else {
    buf.writeUInt32LE(0x400000, opt + 28);
    buf.writeUInt16LE(2, opt + 68); // Windows GUI
  }

  // Optional synthetic import table placed inside .text
  if (dllName && importNames.length > 0) {
    const dirOffset = is64Bit ? opt + 120 : opt + 104;
    const importDescOffset = rawSectionOffset;
    const importDescRva = sectionVirtualAddr;

    const entryWidth = is64Bit ? 8 : 4;
    const thunkTableOffset = importDescOffset + 40; // 2 descriptors (1 + null terminator)
    const thunkTableRva = sectionVirtualAddr + (thunkTableOffset - rawSectionOffset);

    let cursorOffset = thunkTableOffset + (importNames.length + 1) * entryWidth;
    const dllNameOffset = cursorOffset;
    const dllNameRva = sectionVirtualAddr + (dllNameOffset - rawSectionOffset);
    buf.write(dllName, dllNameOffset, "ascii");
    cursorOffset += dllName.length + 1;

    // Import Descriptor
    buf.writeUInt32LE(thunkTableRva, importDescOffset); // OriginalFirstThunk
    buf.writeUInt32LE(dllNameRva, importDescOffset + 12); // Name RVA
    buf.writeUInt32LE(thunkTableRva, importDescOffset + 16); // FirstThunk

    // Data directory entry for imports
    buf.writeUInt32LE(importDescRva, dirOffset);
    buf.writeUInt32LE(40, dirOffset + 4);

    // Thunks + Hint/Name entries
    importNames.forEach((name, idx) => {
      const hintNameOffset = cursorOffset;
      const hintNameRva = sectionVirtualAddr + (hintNameOffset - rawSectionOffset);
      buf.writeUInt16LE(0, hintNameOffset); // Hint
      buf.write(name, hintNameOffset + 2, "ascii");
      cursorOffset += 2 + name.length + 1;

      const tOff = thunkTableOffset + idx * entryWidth;
      if (is64Bit) {
        buf.writeBigUInt64LE(BigInt(hintNameRva), tOff);
      } else {
        buf.writeUInt32LE(hintNameRva, tOff);
      }
    });
  } else {
    sectionData.copy(buf, rawSectionOffset);
  }

  // First section header (40 bytes)
  buf.write(".text", sectionTableOffset, "ascii");
  const rawSize = Math.max(sectionData.length, 0x200);
  buf.writeUInt32LE(rawSize, sectionTableOffset + 8); // VirtualSize
  buf.writeUInt32LE(sectionVirtualAddr, sectionTableOffset + 12); // VirtualAddress
  buf.writeUInt32LE(rawSize, sectionTableOffset + 16); // SizeOfRawData
  buf.writeUInt32LE(rawSectionOffset, sectionTableOffset + 20); // PointerToRawData
  buf.writeUInt32LE(sectionCharacteristics, sectionTableOffset + 36);

  return buf;
};

describe("PE validator & parser", () => {
  it("rejects empty, tiny, non-MZ, and malformed e_lfanew buffers", () => {
    assert.equal(validatePEBuffer(Buffer.alloc(0)).valid, false);
    assert.equal(validatePEBuffer(Buffer.alloc(32)).valid, false);
    assert.equal(validatePEBuffer(Buffer.from("A".repeat(128))).valid, false);

    const badOffset = Buffer.alloc(128, 0);
    badOffset.write("MZ", 0, "ascii");
    badOffset.writeUInt32LE(0xffffff00, 0x3c);
    assert.equal(validatePEBuffer(badOffset).valid, false);

    const badNtSig = Buffer.alloc(128, 0);
    badNtSig.write("MZ", 0, "ascii");
    badNtSig.writeUInt32LE(0x40, 0x3c);
    badNtSig.write("XXXX", 0x40, "ascii");
    assert.equal(validatePEBuffer(badNtSig).valid, false);
  });

  it("parses valid synthetic PE32+ and preserves is64Bit flag", () => {
    const pe = buildSyntheticPE({
      is64Bit: true,
      dllName: "KERNEL32.dll",
      importNames: ["GetProcAddress", "LoadLibraryA"],
    });
    const parsed = parsePEBinary(pe);
    assert.equal(parsed.is64Bit, true);
    assert.equal(parsed.subsystem, "Windows CUI (Console)");
    assert.equal(parsed.sections.length, 1);
    assert.equal(parsed.sections[0].name, ".text");
    assert.equal(parsed.imports.length, 2);
    assert.equal(parsed.imports[0].dllName, "KERNEL32.dll");
    assert.equal(parsed.imports[0].functionName, "GetProcAddress");
    assert.equal(parsed.isSuspicious, false);
  });

  it("detects W^X sections and critical suspicious APIs on PE32", () => {
    const pe = buildSyntheticPE({
      is64Bit: false,
      sectionCharacteristics: 0xe0000020, // CODE | EXECUTE | READ | WRITE
      dllName: "KERNEL32.dll",
      importNames: ["WriteProcessMemory", "CreateRemoteThread"],
    });
    const parsed = parsePEBinary(pe);
    assert.equal(parsed.is64Bit, false);
    assert.equal(parsed.isSuspicious, true);
    assert.ok(parsed.suspiciousScore >= 70);
    assert.ok(parsed.indicators.some((i) => i.type === "wx_section"));
    assert.ok(parsed.indicators.some((i) => i.type === "suspicious_api"));
  });

  it("caps malicious declared section count and flags zeroed timestamps", () => {
    const pe = buildSyntheticPE({
      declaredSections: 65535,
      timestamp: 0,
    });
    const parsed = parsePEBinary(pe);
    assert.ok(parsed.sections.length <= 96);
    assert.equal(parsed.compileTime, null);
    assert.ok(parsed.indicators.some((i) => i.type === "malformed_header"));
    assert.ok(parsed.indicators.some((i) => i.type === "timestamp_anomaly"));
  });

  it("calculates Shannon entropy accurately", () => {
    assert.equal(calculateEntropy(Buffer.alloc(256, 0)), 0);
    const uniform = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
    assert.equal(calculateEntropy(uniform), 8);
  });

  it("falls back safely in analyzePEBuffer without crashing on malformed data", () => {
    const result = analyzePEBuffer(Buffer.from("not a valid PE file"));
    assert.equal(result.compileTime, null);
    assert.equal(result.sections[0].name, ".raw_data");
    assert.ok(result.indicators.some((i) => i.type === "parser_warning"));
  });
});

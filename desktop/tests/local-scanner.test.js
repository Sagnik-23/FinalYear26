import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, "..");

const { scanLocalFile, verifyAgentToken } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "agentWorker.js")).href
);

/**
 * Build a harmless synthetic PE32 or PE32+ fixture (never executed).
 */
const buildSyntheticPE = ({
  is64Bit = true,
  sectionCharacteristics = 0x60000020,
  dllName = "KERNEL32.dll",
  importNames = ["GetTickCount"],
  corruptImportRva = false,
  corruptHeaderSize = false,
} = {}) => {
  const peOffset = 0x40;
  const optSize = is64Bit ? 0xf0 : 0xe0;
  const sectionTableOffset = peOffset + 4 + 20 + optSize;
  const rawSectionOffset = 0x400;
  const sectionVirtualAddr = 0x1000;
  const buf = Buffer.alloc(0x800, 0);

  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(peOffset, 0x3c);
  buf.writeUInt32LE(0x00004550, peOffset);

  const coff = peOffset + 4;
  buf.writeUInt16LE(is64Bit ? 0x8664 : 0x014c, coff);
  buf.writeUInt16LE(1, coff + 2);
  buf.writeUInt32LE(Math.floor(Date.UTC(2025, 0, 10) / 1000), coff + 4);
  buf.writeUInt16LE(corruptHeaderSize ? 0xffff : optSize, coff + 16);

  const opt = coff + 20;
  buf.writeUInt16LE(is64Bit ? 0x20b : 0x10b, opt);
  buf.writeUInt32LE(sectionVirtualAddr, opt + 16);
  if (is64Bit) {
    buf.writeBigUInt64LE(0x140000000n, opt + 24);
    buf.writeUInt16LE(3, opt + 68);
  } else {
    buf.writeUInt32LE(0x400000, opt + 28);
    buf.writeUInt16LE(2, opt + 68);
  }

  const dirOffset = is64Bit ? opt + 120 : opt + 104;
  if (corruptImportRva) {
    buf.writeUInt32LE(0x7fffffff, dirOffset);
    buf.writeUInt32LE(0x1000, dirOffset + 4);
  } else if (importNames.length > 0) {
    const importDescOffset = rawSectionOffset;
    const entryWidth = is64Bit ? 8 : 4;
    const thunkTableOffset = importDescOffset + 40;
    const thunkTableRva = sectionVirtualAddr + 40;
    let cursor = thunkTableOffset + (importNames.length + 1) * entryWidth;
    const dllNameOffset = cursor;
    const dllNameRva = sectionVirtualAddr + (dllNameOffset - rawSectionOffset);
    buf.write(dllName, dllNameOffset, "ascii");
    cursor += dllName.length + 1;

    buf.writeUInt32LE(thunkTableRva, importDescOffset);
    buf.writeUInt32LE(dllNameRva, importDescOffset + 12);
    buf.writeUInt32LE(thunkTableRva, importDescOffset + 16);
    buf.writeUInt32LE(sectionVirtualAddr, dirOffset);
    buf.writeUInt32LE(40, dirOffset + 4);

    importNames.forEach((name, idx) => {
      const hintOffset = cursor;
      const hintRva = sectionVirtualAddr + (hintOffset - rawSectionOffset);
      buf.writeUInt16LE(0, hintOffset);
      buf.write(name, hintOffset + 2, "ascii");
      cursor += 2 + name.length + 1;
      const tOff = thunkTableOffset + idx * entryWidth;
      if (is64Bit) buf.writeBigUInt64LE(BigInt(hintRva), tOff);
      else buf.writeUInt32LE(hintRva, tOff);
    });
  }

  buf.write(".text", sectionTableOffset, "ascii");
  buf.writeUInt32LE(0x200, sectionTableOffset + 8);
  buf.writeUInt32LE(sectionVirtualAddr, sectionTableOffset + 12);
  buf.writeUInt32LE(0x200, sectionTableOffset + 16);
  buf.writeUInt32LE(rawSectionOffset, sectionTableOffset + 20);
  buf.writeUInt32LE(sectionCharacteristics, sectionTableOffset + 36);

  return buf;
};

let tmpDir;
const writeFixture = (name, buf) => {
  const full = path.join(tmpDir, name);
  fs.writeFileSync(full, buf);
  return full;
};

before(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pe-guardian-scan-tests-"));
});

after(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

describe("Local Static PE Scanning Engine", () => {
  it("1. scans a valid PE32 file accurately", async () => {
    const buf = buildSyntheticPE({ is64Bit: false });
    const fp = writeFixture("valid32.exe", buf);
    const res = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r1",
      scanId: "s1",
      samplePath: fp,
      originalFilename: "valid32.exe",
    });
    assert.equal(res.status, "completed");
    assert.equal(res.assessment, "no_suspicious_indicators");
    assert.equal(res.pe.is64Bit, false);
    assert.equal(res.pe.sections.length, 1);
    assert.equal(res.pe.imports[0].functionName, "GetTickCount");
    assert.equal(res.mlInference.engineType, "heuristic-v1");
    assert.equal(res.mlInference.isTrainedModel, false);
  });

  it("2. scans a valid PE32+ file and verifies exact MD5/SHA-1/SHA-256 hashes", async () => {
    const buf = buildSyntheticPE({ is64Bit: true });
    const fp = writeFixture("valid64.exe", buf);
    const res1 = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r2",
      scanId: "s2",
      samplePath: fp,
      originalFilename: "valid64.exe",
    });
    const res2 = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r2b",
      scanId: "s2b",
      samplePath: fp,
      originalFilename: "valid64.exe",
    });
    assert.equal(res1.status, "completed");
    assert.equal(res1.pe.is64Bit, true);
    assert.equal(res1.hashes.sha256, crypto.createHash("sha256").update(buf).digest("hex"));
    assert.equal(res1.hashes.sha1, crypto.createHash("sha1").update(buf).digest("hex"));
    assert.equal(res1.hashes.md5, crypto.createHash("md5").update(buf).digest("hex"));
    assert.equal(res1.hashes.sha256, res2.hashes.sha256);
  });

  it("3. detects W^X sections and suspicious APIs", async () => {
    const buf = buildSyntheticPE({
      is64Bit: true,
      sectionCharacteristics: 0xe0000020,
      importNames: ["WriteProcessMemory", "CreateRemoteThread"],
    });
    const fp = writeFixture("suspicious.exe", buf);
    const res = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r3",
      scanId: "s3",
      samplePath: fp,
      originalFilename: "suspicious.exe",
    });
    assert.equal(res.assessment, "suspicious_detected");
    assert.ok(res.indicators.some((i) => i.type === "wx_section"));
    assert.ok(res.indicators.some((i) => i.type === "suspicious_api"));
  });

  it("4. rejects empty files cleanly", async () => {
    const fp = writeFixture("empty.exe", Buffer.alloc(0));
    const res = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r4",
      scanId: "s4",
      samplePath: fp,
      originalFilename: "empty.exe",
    });
    assert.equal(res.status, "rejected");
    assert.equal(res.assessment, "unsupported_or_invalid");
  });

  it("5. flags invalid non-PE executables cleanly", async () => {
    const fp = writeFixture("fake.exe", Buffer.from("definitely not a PE file".repeat(10)));
    const res = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r5",
      scanId: "s5",
      samplePath: fp,
      originalFilename: "fake.exe",
    });
    assert.equal(res.assessment, "unsupported_or_invalid");
    assert.ok(res.hashes.sha256);
    assert.ok(res.errors.length > 0);
  });

  it("6. handles corrupted optional header size and malformed import table safely", async () => {
    const buf1 = buildSyntheticPE({ corruptHeaderSize: true });
    const fp1 = writeFixture("corrupt_hdr.exe", buf1);
    const res1 = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r6a",
      scanId: "s6a",
      samplePath: fp1,
      originalFilename: "corrupt_hdr.exe",
    });
    assert.equal(res1.status, "completed");
    assert.ok(res1.indicators.some((i) => i.type === "malformed_header"));

    const buf2 = buildSyntheticPE({ corruptImportRva: true });
    const fp2 = writeFixture("corrupt_imp.exe", buf2);
    const res2 = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r6b",
      scanId: "s6b",
      samplePath: fp2,
      originalFilename: "corrupt_imp.exe",
    });
    assert.equal(res2.status, "completed");
    assert.equal(res2.pe.imports.length, 0);
  });

  it("7. rejects unsupported file extensions", async () => {
    const fp = writeFixture("notes.txt", Buffer.from("hello"));
    const res = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r7",
      scanId: "s7",
      samplePath: fp,
      originalFilename: "notes.txt",
    });
    assert.equal(res.status, "rejected");
    assert.equal(res.assessment, "unsupported_or_invalid");
  });

  it("8. enforces maximum file size limit", async () => {
    const fp = writeFixture("oversized.exe", Buffer.alloc(2048, 0));
    const res = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r8",
      scanId: "s8",
      samplePath: fp,
      originalFilename: "oversized.exe",
      maxSizeBytes: 1024,
    });
    assert.equal(res.status, "rejected");
    assert.match(res.errors[0], /exceeds limit/i);
  });

  it("9. rejects missing or invalid session tokens", () => {
    const token = crypto.randomBytes(32).toString("hex");
    assert.equal(verifyAgentToken(token, token), true);
    assert.equal(verifyAgentToken("wrong-token", token), false);
    assert.equal(verifyAgentToken("", token), false);
    assert.equal(verifyAgentToken(null, token), false);
  });

  it("10. rejects invalid scan requests (empty path / null byte / missing file)", async () => {
    const rEmpty = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r10a",
      scanId: "s10a",
      samplePath: "",
      originalFilename: "a.exe",
    });
    assert.equal(rEmpty.status, "rejected");

    const rNull = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r10b",
      scanId: "s10b",
      samplePath: "C:\\bad\0path.exe",
      originalFilename: "a.exe",
    });
    assert.equal(rNull.status, "rejected");

    const rMissing = await scanLocalFile({
      type: "scan",
      authToken: "t",
      requestId: "r10c",
      scanId: "s10c",
      samplePath: path.join(tmpDir, "does-not-exist.exe"),
      originalFilename: "does-not-exist.exe",
    });
    assert.equal(rMissing.status, "failed");
  });
});

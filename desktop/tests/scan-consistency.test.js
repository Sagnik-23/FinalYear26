import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, "..");

const { scanLocalFile } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "agentWorker.js")).href
);
const { FolderMonitorService } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "folderMonitor.js")).href
);

function buildSyntheticPE(extraPayloadByte = 0x90) {
  const buf = Buffer.alloc(1024, 0);
  // DOS header
  buf.write("MZ", 0);
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew
  // NT header
  buf.write("PE\0\0", 0x80);
  buf.writeUInt16LE(0x8664, 0x84); // AMD64
  buf.writeUInt16LE(1, 0x86); // NumberOfSections
  buf.writeUInt32LE(0x65000000, 0x88); // TimeDateStamp
  buf.writeUInt16LE(0xf0, 0x94); // SizeOfOptionalHeader (PE32+)
  // Optional header
  const opt = 0x98;
  buf.writeUInt16LE(0x20b, opt); // PE32+
  buf.writeUInt32LE(0x1000, opt + 16); // EntryPoint
  buf.writeBigUInt64LE(0x140000000n, opt + 24); // ImageBase
  buf.writeUInt16LE(3, opt + 68); // CUI
  // Section header (.text, READ | EXECUTE)
  const sec = opt + 0xf0;
  buf.write(".text\0\0\0", sec);
  buf.writeUInt32LE(0x200, sec + 8); // VirtualSize
  buf.writeUInt32LE(0x1000, sec + 12); // VirtualAddress
  buf.writeUInt32LE(0x200, sec + 16); // RawSize
  buf.writeUInt32LE(0x200, sec + 20); // PointerToRawData
  buf.writeUInt32LE(0x60000020, sec + 36); // CODE | READ | EXECUTE
  buf.fill(extraPayloadByte, 0x200, 0x400);
  return buf;
}

async function waitForHistory(monitor, expectedCount, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const st = monitor.getState();
    if (st.history.length >= expectedCount) return st;
    await new Promise((r) => setTimeout(r, 40));
  }
  return monitor.getState();
}

describe("Manual vs Automatic scan consistency (Phase 2.5)", () => {
  it("produces identical hashes, assessment, riskScore, and classification across manual, automatic, and repeat scans", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pe-guardian-consistency-"));
    try {
      const samplePath = path.join(tmpDir, "sample.exe");
      const configPath = path.join(tmpDir, "monitoring-config.json");
      fs.writeFileSync(samplePath, buildSyntheticPE(0x41));

      const scanFn = (filePath, originalFilename) =>
        scanLocalFile({
          type: "scan",
          authToken: "t",
          requestId: "req",
          scanId: "scan",
          samplePath: filePath,
          originalFilename,
        });

      // 1. Manual scan
      const manual = await scanFn(samplePath, "sample.exe");

      // 2. Automatic scan via FolderMonitorService
      const monitor = new FolderMonitorService({
        configPath,
        scanFile: scanFn,
        debounceMs: 10,
        stabilityCheckMs: 10,
      });
      await monitor.addFolder(tmpDir);
      monitor.enqueueScan(samplePath, tmpDir, 1);

      const autoState = await waitForHistory(monitor, 1);
      assert.equal(autoState.history.length, 1);
      const autoReport = autoState.history[0].report;

      assert.equal(manual.hashes?.sha256, autoReport.hashes?.sha256);
      assert.equal(manual.assessment, autoReport.assessment);
      assert.equal(
        manual.threatAssessmentV2?.riskScore,
        autoReport.threatAssessmentV2?.riskScore
      );
      assert.equal(
        manual.threatAssessmentV2?.detectionStatus,
        autoReport.threatAssessmentV2?.detectionStatus
      );
      assert.equal(
        manual.threatAssessmentV2?.malwareClass,
        autoReport.threatAssessmentV2?.malwareClass
      );
      assert.equal(
        manual.threatAssessmentV2?.softwareCategory,
        autoReport.threatAssessmentV2?.softwareCategory
      );

      // 3. Simulated restart (new monitor instance loading same config)
      monitor.dispose();
      const monitor2 = new FolderMonitorService({
        configPath,
        scanFile: scanFn,
        debounceMs: 10,
        stabilityCheckMs: 10,
      });
      monitor2.enqueueScan(samplePath, tmpDir, 1);
      const repeatState = await waitForHistory(monitor2, 1);
      const repeatReport = repeatState.history[0].report;
      assert.equal(manual.hashes?.sha256, repeatReport.hashes?.sha256);
      assert.equal(
        manual.threatAssessmentV2?.riskScore,
        repeatReport.threatAssessmentV2?.riskScore
      );

      // 4. Modify file -> must produce new hash and new history entry
      fs.writeFileSync(samplePath, buildSyntheticPE(0x42));
      monitor2.enqueueScan(samplePath, tmpDir, 1);
      const updatedState = await waitForHistory(monitor2, 2);
      assert.equal(updatedState.history.length, 2);
      assert.notEqual(
        updatedState.history[0].report.hashes?.sha256,
        manual.hashes?.sha256
      );
      monitor2.dispose();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

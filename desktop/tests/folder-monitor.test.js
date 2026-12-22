import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, "..");

const { FolderMonitorService, isOverlappingPath, isSystemDirectory } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "folderMonitor.js")).href
);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const makeMockReport = (filePath, suspicious = false) => {
  const buf = fs.existsSync(filePath) ? fs.readFileSync(filePath) : Buffer.from("missing");
  const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
  return {
    scanId: `mock-${Date.now()}`,
    requestId: `req-${Date.now()}`,
    status: "completed",
    assessment: suspicious ? "suspicious_detected" : "no_suspicious_indicators",
    assessmentSummary: suspicious ? "Suspicious" : "Clean",
    startedAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
    file: {
      filename: path.basename(filePath),
      fileSize: buf.length,
      extension: path.extname(filePath).toLowerCase(),
      fileType: "PE32+",
    },
    hashes: { md5: "", sha1: "", sha256 },
    indicators: [],
    warnings: [],
    errors: [],
    tempFileCleaned: true,
    threatAssessmentV2: {
      engineVersion: "evidence-v2",
      detectionStatus: suspicious ? "suspicious" : "no_suspicious_indicators",
      softwareCategory: "unknown_unclassified",
      malwareClass: suspicious ? "trojan" : null,
      displayClassification: suspicious ? "Suspicious Test" : "No Suspicious Indicators",
      riskScore: suspicious ? 70 : 0,
      confidence: suspicious ? 0.65 : 0.35,
      confidenceType: "estimated_heuristic",
      confidenceNote: "Estimated",
      severity: suspicious ? "high" : "info",
      summary: "Test summary",
      evidence: [],
    },
  };
};

describe("FolderMonitorService", () => {
  let tmpRoot;
  let configPath;
  let watchDir;
  let subDir;
  let otherDir;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "pe-guardian-monitor-test-"));
    configPath = path.join(tmpRoot, "monitoring-config.json");
    watchDir = path.join(tmpRoot, "watch");
    subDir = path.join(watchDir, "nested");
    otherDir = path.join(tmpRoot, "other");
    fs.mkdirSync(watchDir, { recursive: true });
    fs.mkdirSync(subDir, { recursive: true });
    fs.mkdirSync(otherDir, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("adds, persists, reloads, and removes monitored folders", async () => {
    const m1 = new FolderMonitorService({
      configPath,
      scanFile: async (fp) => makeMockReport(fp),
    });
    const addRes = await m1.addFolder(watchDir);
    assert.equal(addRes.ok, true);
    assert.equal(m1.getState().folders.length, 1);
    m1.dispose();

    const m2 = new FolderMonitorService({
      configPath,
      scanFile: async (fp) => makeMockReport(fp),
    });
    assert.equal(m2.getState().folders.length, 1);
    assert.equal(m2.removeFolder(addRes.folder.id), true);
    assert.equal(m2.getState().folders.length, 0);
    m2.dispose();
  });

  it("rejects overlapping/duplicate folders and Windows system directories", async () => {
    assert.equal(isOverlappingPath(watchDir, subDir), true);
    assert.equal(isOverlappingPath(watchDir, otherDir), false);
    if (process.platform === "win32") {
      assert.equal(isSystemDirectory("C:\\Windows\\System32"), true);
    }

    const m = new FolderMonitorService({
      configPath,
      scanFile: async (fp) => makeMockReport(fp),
    });
    await m.addFolder(watchDir);
    const dup = await m.addFolder(subDir);
    assert.equal(dup.ok, false);
    assert.match(dup.error, /overlaps/i);
    if (process.platform === "win32") {
      const sys = await m.addFolder("C:\\Windows\\System32");
      assert.equal(sys.ok, false);
    }
    m.dispose();
  });

  it("detects new PE file, ignores .txt, notifies on suspicious, and deduplicates unchanged content", async () => {
    const scanned = [];
    const notifications = [];
    const m = new FolderMonitorService({
      configPath,
      debounceMs: 120,
      stabilityCheckMs: 120,
      scanFile: async (fp) => {
        scanned.push(fp);
        return makeMockReport(fp, path.basename(fp).includes("bad"));
      },
      onNotify: (title, body, kind) => notifications.push({ title, body, kind }),
    });

    await m.addFolder(watchDir);
    m.start();

    fs.writeFileSync(path.join(watchDir, "ignore.txt"), "hello world");
    const badPath = path.join(watchDir, "bad_sample.exe");
    fs.writeFileSync(badPath, Buffer.from("synthetic content v1"));

    await sleep(750);
    assert.equal(scanned.length, 1);
    assert.equal(notifications.length, 1);
    assert.equal(notifications[0].kind, "detection");
    assert.equal(m.getState().suspiciousCount, 1);

    // Re-writing identical content should not duplicate history
    fs.writeFileSync(badPath, Buffer.from("synthetic content v1"));
    await sleep(600);
    assert.equal(m.getState().history.length, 1);

    // Modifying content triggers a new scan & history entry
    fs.writeFileSync(badPath, Buffer.from("synthetic content v2 - changed"));
    await sleep(750);
    assert.equal(m.getState().history.length, 2);

    m.dispose();
  });

  it("enforces maxConcurrency and handles pause/resume/recover cleanly", async () => {
    let activeNow = 0;
    let peakActive = 0;
    const m = new FolderMonitorService({
      configPath,
      debounceMs: 60,
      stabilityCheckMs: 60,
      maxConcurrency: 1,
      scanFile: async (fp) => {
        activeNow++;
        peakActive = Math.max(peakActive, activeNow);
        await sleep(120);
        activeNow--;
        return makeMockReport(fp);
      },
    });

    await m.addFolder(watchDir);
    m.start();
    assert.equal(m.getState().running, true);

    fs.writeFileSync(path.join(watchDir, "a.exe"), "fileA");
    fs.writeFileSync(path.join(watchDir, "b.exe"), "fileB");
    await sleep(800);
    assert.equal(peakActive, 1, "Concurrency must not exceed maxConcurrency=1");

    m.pause();
    assert.equal(m.getState().paused, true);
    assert.equal(m.getState().running, false);

    m.recover();
    assert.equal(m.getState().paused, true);

    m.resume();
    assert.equal(m.getState().running, true);

    m.dispose();
  });

  it("handles deleted/disconnected monitored folder gracefully without crashing", async () => {
    const notifications = [];
    const ephemeral = path.join(tmpRoot, "removable");
    fs.mkdirSync(ephemeral, { recursive: true });

    const m = new FolderMonitorService({
      configPath,
      scanFile: async (fp) => makeMockReport(fp),
      onNotify: (title, body, kind) => notifications.push({ title, body, kind }),
    });
    await m.addFolder(ephemeral);
    m.start();

    fs.rmSync(ephemeral, { recursive: true, force: true });
    const state = m.getState();
    assert.equal(state.folders[0].available, false);
    assert.ok(notifications.some((n) => n.kind === "warning"));
    assert.ok(state.alerts.length >= 1);
    m.dispose();
  });

  it("persists notification preference and falls back to in-app alerts when unsupported or failing", async () => {
    let called = 0;
    const m1 = new FolderMonitorService({
      configPath,
      isNotificationsSupported: () => false,
      scanFile: async (fp) => makeMockReport(fp, true),
      onNotify: () => {
        called++;
        return { delivered: true };
      },
    });
    const ephemeral = path.join(tmpRoot, "dropdir");
    fs.mkdirSync(ephemeral, { recursive: true });
    await m1.addFolder(ephemeral);
    m1.start();
    fs.rmSync(ephemeral, { recursive: true, force: true });

    const s1 = m1.getState();
    assert.equal(called, 0);
    assert.equal(s1.notificationsSupported, false);
    assert.equal(s1.alerts[0].nativeDelivered, false);
    assert.match(s1.alerts[0].deliveryError, /not supported/i);

    m1.setNotificationsEnabled(false);
    m1.dispose();

    const m2 = new FolderMonitorService({
      configPath,
      isNotificationsSupported: () => true,
      scanFile: async (fp) => makeMockReport(fp),
      onNotify: () => {
        throw new Error("Simulated toast failure");
      },
    });
    assert.equal(m2.getState().notificationsEnabled, false);
    m2.setNotificationsEnabled(true);
    m2.enqueueScan(path.join(watchDir, "q1.exe"), watchDir, 0);
    m2.dispose();
  });

  it("emits queue_full alert when queue exceeds maxQueueSize", () => {
    const m = new FolderMonitorService({
      configPath,
      maxConcurrency: 0,
      maxQueueSize: 1,
      scanFile: async (fp) => makeMockReport(fp),
    });
    m.enqueueScan(path.join(watchDir, "one.exe"), watchDir, 0);
    m.enqueueScan(path.join(watchDir, "two.exe"), watchDir, 0);
    const state = m.getState();
    assert.ok(state.alerts.some((a) => /Queue Full/i.test(a.title)));
    m.dispose();
  });
});

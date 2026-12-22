import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, "..");

const { QuarantineManager } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "quarantineManager.js")).href
);
const { startPackagedStaticServer } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "staticServer.js")).href
);

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

const makeReport = (buf, name = "sample.exe") => ({
  scanId: "scan-1",
  requestId: "req-1",
  status: "completed",
  assessment: "suspicious_detected",
  assessmentSummary: "Suspicious",
  startedAt: new Date().toISOString(),
  completedAt: new Date().toISOString(),
  file: { filename: name, fileSize: buf.length, extension: ".exe", fileType: "PE32+" },
  hashes: { md5: "", sha1: "", sha256: sha256(buf) },
  indicators: [],
  warnings: [],
  errors: [],
  tempFileCleaned: true,
  threatAssessmentV2: {
    engineVersion: "evidence-v2",
    detectionStatus: "suspicious",
    softwareCategory: "unknown_unclassified",
    malwareClass: "trojan",
    displayClassification: "Suspicious (Test)",
    riskScore: 65,
    confidence: 0.6,
    confidenceType: "estimated_heuristic",
    confidenceNote: "Estimated",
    severity: "high",
    summary: "Test",
    evidence: [
      {
        id: "ev1",
        correlatedGroup: "g1",
        signal: "Test Signal",
        strength: "strong",
        rawPoints: 25,
        appliedPoints: 25,
        description: "Test description",
      },
    ],
  },
});

describe("QuarantineManager", () => {
  let tmpRoot;
  let userDataDir;
  let srcDir;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "pe-quarantine-test-"));
    userDataDir = path.join(tmpRoot, "userData");
    srcDir = path.join(tmpRoot, "samples");
    fs.mkdirSync(srcDir, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("quarantines a file safely with SHA-256 verification and restores it identically", async () => {
    const content = Buffer.from("harmless synthetic binary payload v1");
    const samplePath = path.join(srcDir, "test_app.exe");
    fs.writeFileSync(samplePath, content);

    const mgr = new QuarantineManager(userDataDir);
    const qRes = await mgr.quarantineFile(samplePath, makeReport(content, "test_app.exe"));
    assert.equal(qRes.ok, true);
    assert.equal(qRes.verifiedHash, sha256(content));
    assert.equal(fs.existsSync(samplePath), false);
    assert.equal(fs.existsSync(path.join(mgr.getQuarantineDir(), qRes.entry.storedFilename)), true);

    // Reload manager to verify persistence across restarts
    const mgr2 = new QuarantineManager(userDataDir);
    const entries = mgr2.listEntries();
    assert.equal(entries.length, 1);
    assert.equal(entries[0].status, "quarantined");

    const rRes = await mgr2.restoreFile(entries[0].id);
    assert.equal(rRes.ok, true);
    assert.equal(rRes.verifiedHash, sha256(content));
    assert.equal(fs.existsSync(samplePath), true);
    assert.equal(sha256(fs.readFileSync(samplePath)), sha256(content));
    assert.equal(mgr2.getEntry(entries[0].id).status, "restored");
  });

  it("rejects quarantine when file hash changed after scan (preserving original)", async () => {
    const orig = Buffer.from("original content");
    const modified = Buffer.from("modified after scan!");
    const samplePath = path.join(srcDir, "changed.exe");
    fs.writeFileSync(samplePath, modified);

    const mgr = new QuarantineManager(userDataDir);
    const res = await mgr.quarantineFile(samplePath, makeReport(orig, "changed.exe"));
    assert.equal(res.ok, false);
    assert.match(res.error, /SHA-256 mismatch/i);
    assert.equal(fs.existsSync(samplePath), true);
  });

  it("handles restore destination conflicts without overwriting existing file", async () => {
    const content = Buffer.from("quarantined bytes");
    const samplePath = path.join(srcDir, "conflict.exe");
    fs.writeFileSync(samplePath, content);

    const mgr = new QuarantineManager(userDataDir);
    const qRes = await mgr.quarantineFile(samplePath, makeReport(content, "conflict.exe"));
    assert.equal(qRes.ok, true);

    // Create a new file at original location
    const newer = Buffer.from("newer file already here");
    fs.writeFileSync(samplePath, newer);

    const conflictRes = await mgr.restoreFile(qRes.entry.id);
    assert.equal(conflictRes.ok, false);
    assert.equal(conflictRes.conflict, true);
    assert.deepEqual(fs.readFileSync(samplePath), newer);

    // Restore to alternate destination
    const altPath = path.join(srcDir, "conflict_restored.exe");
    const altRes = await mgr.restoreFile(qRes.entry.id, { destinationPath: altPath });
    assert.equal(altRes.ok, true);
    assert.deepEqual(fs.readFileSync(altPath), content);
    assert.deepEqual(fs.readFileSync(samplePath), newer);
  });

  it("detects corrupted quarantined artifact hash mismatch before restoration", async () => {
    const content = Buffer.from("clean quarantined bytes");
    const samplePath = path.join(srcDir, "tamper.exe");
    fs.writeFileSync(samplePath, content);

    const mgr = new QuarantineManager(userDataDir);
    const qRes = await mgr.quarantineFile(samplePath, makeReport(content, "tamper.exe"));
    assert.equal(qRes.ok, true);

    // Simulate corruption inside vault
    fs.writeFileSync(
      path.join(mgr.getQuarantineDir(), qRes.entry.storedFilename),
      Buffer.from("CORRUPTED")
    );

    const rRes = await mgr.restoreFile(qRes.entry.id);
    assert.equal(rRes.ok, false);
    assert.match(rRes.error, /integrity verification failed/i);
    assert.equal(fs.existsSync(samplePath), false);
  });

  it("permanently deletes quarantined file cleanly and blocks subsequent restore", async () => {
    const content = Buffer.from("to delete");
    const samplePath = path.join(srcDir, "delete_me.exe");
    fs.writeFileSync(samplePath, content);

    const mgr = new QuarantineManager(userDataDir);
    const qRes = await mgr.quarantineFile(samplePath, makeReport(content, "delete_me.exe"));
    const dRes = await mgr.deletePermanently(qRes.entry.id);
    assert.equal(dRes.ok, true);
    assert.equal(mgr.getEntry(qRes.entry.id).status, "deleted");
    assert.equal(
      fs.existsSync(path.join(mgr.getQuarantineDir(), qRes.entry.storedFilename)),
      false
    );

    const restoreAfter = await mgr.restoreFile(qRes.entry.id);
    assert.equal(restoreAfter.ok, false);
  });

  it("cleans up interrupted .quarantine.tmp files on startup", () => {
    const qDir = path.join(userDataDir, "quarantine-vault");
    fs.mkdirSync(qDir, { recursive: true });
    const orphanTmp = path.join(qDir, "interrupted-id.quarantine.tmp");
    fs.writeFileSync(orphanTmp, "partial");

    new QuarantineManager(userDataDir);
    assert.equal(fs.existsSync(orphanTmp), false);
  });

  it("rejects invalid paths and quarantine of duplicate/already-quarantined files", async () => {
    const mgr = new QuarantineManager(userDataDir);
    const bad1 = await mgr.quarantineFile("", makeReport(Buffer.from("x")));
    assert.equal(bad1.ok, false);
    const bad2 = await mgr.quarantineFile("C:\\bad\0.exe", makeReport(Buffer.from("x")));
    assert.equal(bad2.ok, false);
    const bad3 = await mgr.quarantineFile(
      path.join(mgr.getQuarantineDir(), "already.quarantine"),
      makeReport(Buffer.from("x"))
    );
    assert.equal(bad3.ok, false);
  });

  it("recreates missing original directory on restore and preserves Unicode filename", async () => {
    const nestedDir = path.join(srcDir, "missing_folder");
    fs.mkdirSync(nestedDir, { recursive: true });
    const content = Buffer.from("unicode restore test payload");
    const unicodeName = "tést_файл_サンプル.exe";
    const samplePath = path.join(nestedDir, unicodeName);
    fs.writeFileSync(samplePath, content);

    const mgr = new QuarantineManager(userDataDir);
    const qRes = await mgr.quarantineFile(samplePath, makeReport(content, unicodeName));
    assert.equal(qRes.ok, true);

    // Delete original directory completely before restore
    fs.rmSync(nestedDir, { recursive: true, force: true });
    assert.equal(fs.existsSync(nestedDir), false);

    const rRes = await mgr.restoreFile(qRes.entry.id);
    assert.equal(rRes.ok, true);
    assert.equal(fs.existsSync(samplePath), true);
    assert.equal(sha256(fs.readFileSync(samplePath)), sha256(content));
  });

  it("supports explicit overwrite safely and rejects repeated restore after success", async () => {
    const content = Buffer.from("original quarantined payload");
    const samplePath = path.join(srcDir, "overwrite.exe");
    fs.writeFileSync(samplePath, content);

    const mgr = new QuarantineManager(userDataDir);
    const qRes = await mgr.quarantineFile(samplePath, makeReport(content, "overwrite.exe"));
    fs.writeFileSync(samplePath, Buffer.from("newer existing file"));

    const owRes = await mgr.restoreFile(qRes.entry.id, { overwrite: true });
    assert.equal(owRes.ok, true);
    assert.deepEqual(fs.readFileSync(samplePath), content);

    const secondRestore = await mgr.restoreFile(qRes.entry.id);
    assert.equal(secondRestore.ok, false);
    assert.match(secondRestore.error, /already restored/i);
  });

  it("recovers interrupted 'restoring' manifest entries on startup without losing files", async () => {
    const content = Buffer.from("crash recovery bytes");
    const samplePath = path.join(srcDir, "recover.exe");
    fs.writeFileSync(samplePath, content);

    const mgr = new QuarantineManager(userDataDir);
    const qRes = await mgr.quarantineFile(samplePath, makeReport(content, "recover.exe"));
    const manifestPath = path.join(userDataDir, "quarantine-manifest.json");
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

    // Case A: crashed before destination written -> revert to quarantined
    manifest.entries[0].status = "restoring";
    manifest.entries[0].pendingRestorePath = samplePath;
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    const mgrRecoveredA = new QuarantineManager(userDataDir);
    assert.equal(mgrRecoveredA.getEntry(qRes.entry.id).status, "quarantined");

    // Case B: crashed after destination fully written with matching hash -> finalize to restored
    fs.writeFileSync(samplePath, content);
    manifest.entries[0].status = "restoring";
    manifest.entries[0].pendingRestorePath = samplePath;
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    const mgrRecoveredB = new QuarantineManager(userDataDir);
    assert.equal(mgrRecoveredB.getEntry(qRes.entry.id).status, "restored");
    assert.equal(
      fs.existsSync(path.join(mgrRecoveredB.getQuarantineDir(), qRes.entry.storedFilename)),
      false
    );
  });
});

describe("Packaged loopback static server", () => {
  it("serves exported Next.js routes on 127.0.0.1 and blocks path traversal", async () => {
    const tmpWeb = fs.mkdtempSync(path.join(os.tmpdir(), "pe-static-test-"));
    fs.mkdirSync(path.join(tmpWeb, "dashboard"), { recursive: true });
    fs.writeFileSync(path.join(tmpWeb, "index.html"), "<h1>Home</h1>");
    fs.writeFileSync(path.join(tmpWeb, "dashboard", "index.html"), "<h1>Dashboard</h1>");

    const srv = await startPackagedStaticServer(tmpWeb);
    try {
      assert.match(srv.origin, /^http:\/\/127\.0\.0\.1:\d+$/);

      const homeRes = await fetch(srv.url);
      assert.equal(homeRes.status, 200);
      assert.match(await homeRes.text(), /Home/);

      const dashRes = await fetch(`${srv.origin}/dashboard`);
      assert.equal(dashRes.status, 200);
      assert.match(await dashRes.text(), /Dashboard/);

      const travRes = await fetch(`${srv.origin}/../../Windows/System32/cmd.exe`);
      assert.equal(travRes.status, 404);
    } finally {
      await srv.close();
      fs.rmSync(tmpWeb, { recursive: true, force: true });
    }
  });
});

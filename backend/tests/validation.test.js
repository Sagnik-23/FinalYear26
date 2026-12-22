import { describe, it } from "node:test";
import assert from "node:assert/strict";
import path from "path";
import {
  normalizeEmail,
  isValidEmail,
  validateRegisterInput,
  validateLoginInput,
  parsePositiveId,
  sanitizeFilename,
  parsePagination,
} from "../src/utils/validation.js";
import { sanitizeAnalysisRecord, chunkArray } from "../src/utils/serializers.js";
import { env, isPathInsideQuarantine } from "../src/config/env.js";

describe("validation utilities", () => {
  it("normalizes and validates email addresses", () => {
    assert.equal(normalizeEmail("  Analyst@Example.COM  "), "analyst@example.com");
    assert.equal(isValidEmail("analyst@example.com"), true);
    assert.equal(isValidEmail("not-an-email"), false);
    assert.equal(isValidEmail("a@b"), false);
    assert.equal(isValidEmail(""), false);
  });

  it("validates register input strictly", () => {
    const ok = validateRegisterInput({
      name: " Alice ",
      email: "ALICE@example.com",
      password: "StrongPassword1!",
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.data.name, "Alice");
    assert.equal(ok.data.email, "alice@example.com");

    const weak = validateRegisterInput({
      name: "A",
      email: "bad",
      password: "123",
    });
    assert.equal(weak.valid, false);
    assert.equal(weak.errors.length, 3);
  });

  it("validates login input", () => {
    assert.equal(
      validateLoginInput({ email: "user@example.com", password: "secret" }).valid,
      true
    );
    assert.equal(validateLoginInput({ email: "bad", password: "" }).valid, false);
  });

  it("parses only valid positive 32-bit integer IDs", () => {
    assert.equal(parsePositiveId("42"), 42);
    assert.equal(parsePositiveId(1), 1);
    assert.equal(parsePositiveId("0"), null);
    assert.equal(parsePositiveId("-5"), null);
    assert.equal(parsePositiveId("1.5"), null);
    assert.equal(parsePositiveId("abc"), null);
    assert.equal(parsePositiveId("1; DROP TABLE analyses"), null);
    assert.equal(parsePositiveId("999999999999"), null);
  });

  it("sanitizes filenames against path traversal and control characters", () => {
    assert.equal(sanitizeFilename("..\\..\\Windows\\System32\\cmd.exe"), "cmd.exe");
    assert.equal(sanitizeFilename("../../etc/passwd.exe"), "passwd.exe");
    assert.equal(sanitizeFilename("bad\x00name<>:\"|?*.exe"), "badname_______.exe");
    assert.equal(sanitizeFilename("..."), "sample.exe");
    assert.equal(sanitizeFilename(""), "sample.exe");
    const longName = `${"a".repeat(300)}.exe`;
    assert.ok(sanitizeFilename(longName).length <= 240);
    assert.ok(sanitizeFilename(longName).endsWith(".exe"));
  });

  it("clamps pagination parameters", () => {
    assert.deepEqual(parsePagination({ page: "0", limit: "999", search: " test " }), {
      page: 1,
      limit: 100,
      offset: 0,
      search: "test",
    });
    assert.deepEqual(parsePagination({ page: "3", limit: "20" }), {
      page: 3,
      limit: 20,
      offset: 40,
      search: "",
    });
  });
});

describe("serializers and quarantine path containment", () => {
  it("strips internal filePath and preserves zero confidence", () => {
    const clean = sanitizeAnalysisRecord({
      id: 7,
      filename: "abc.quarantine",
      originalFilename: "notepad.exe",
      filePath: "D:\\secret\\quarantine\\abc.quarantine",
      confidence: 0,
      malwareFamily: "Benign",
      fromCache: false,
    });
    assert.equal("filePath" in clean, false);
    assert.equal(clean.confidence, 0);
    assert.equal(clean.originalFilename, "notepad.exe");
    assert.equal(clean.inferenceEngine, "heuristic-v1");
  });

  it("chunks arrays cleanly", () => {
    assert.deepEqual(chunkArray([1, 2, 3, 4, 5], 2), [[1, 2], [3, 4], [5]]);
    assert.deepEqual(chunkArray([], 2), []);
  });

  it("verifies quarantine path containment against traversal", () => {
    const safeInside = path.join(env.sampleStorageDir, "sample.quarantine");
    const escaped = path.join(env.sampleStorageDir, "..", "src", "server.js");
    assert.equal(isPathInsideQuarantine(safeInside), true);
    assert.equal(isPathInsideQuarantine(escaped), false);
    assert.equal(isPathInsideQuarantine(env.sampleStorageDir), false);
  });
});

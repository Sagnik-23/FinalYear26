import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "fs";
import jwt from "jsonwebtoken";

// Configure isolated test environment BEFORE importing app/db modules
process.env.NODE_ENV = "test";
process.env.DATABASE_URL = "postgresql://test:test@127.0.0.1:5432/pe_guardian_test";
process.env.JWT_SECRET = "unit-test-only-secret-value-at-least-32-chars-long";
process.env.CORS_ORIGINS = "http://localhost:3000";
process.env.KEEP_UPLOADED_SAMPLES = "false";

const { default: app } = await import("../src/app.js");
const { env } = await import("../src/config/env.js");
const { createRateLimiter } = await import("../src/middleware/rateLimit.middleware.js");

let server;
let baseUrl;

const makeToken = (payload = { id: 1, email: "alice@example.com" }, secret = process.env.JWT_SECRET, options = { algorithm: "HS256", expiresIn: "1h" }) =>
  jwt.sign(payload, secret, options);

before(async () => {
  await new Promise((resolve) => {
    server = app.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

describe("API security & validation tests", () => {
  it("exposes health routes and disables x-powered-by", async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-powered-by"), null);
    const body = await res.json();
    assert.equal(body.success, true);
    assert.equal(body.status, "ok");
  });

  it("returns 404 JSON for unknown routes", async () => {
    const res = await fetch(`${baseUrl}/api/does-not-exist`);
    assert.equal(res.status, 404);
    const body = await res.json();
    assert.equal(body.success, false);
  });

  it("returns 400 on malformed JSON bodies", async () => {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad json",
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.success, false);
  });

  it("enforces CORS allowlist", async () => {
    const allowed = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "http://localhost:3000" },
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers.get("access-control-allow-origin"), "http://localhost:3000");

    const blocked = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "https://evil.example.com" },
    });
    assert.equal(blocked.status, 403);
  });

  it("rejects protected endpoints without valid Bearer JWT", async () => {
    const endpoints = [
      { path: "/api/auth/me", method: "GET" },
      { path: "/api/auth/logout", method: "POST" },
      { path: "/api/analyze/history", method: "GET" },
      { path: "/api/analyze/1", method: "GET" },
      { path: "/api/analyze/1", method: "DELETE" },
      { path: "/api/analyze/upload", method: "POST" },
    ];

    for (const ep of endpoints) {
      const res = await fetch(`${baseUrl}${ep.path}`, { method: ep.method });
      assert.equal(res.status, 401, `${ep.method} ${ep.path} should return 401 without token`);
    }

    const wrongSecret = makeToken({ id: 1, email: "a@b.com" }, "different-secret");
    const resBadSig = await fetch(`${baseUrl}/api/analyze/history`, {
      headers: { Authorization: `Bearer ${wrongSecret}` },
    });
    assert.equal(resBadSig.status, 401);

    const expired = makeToken({ id: 1, email: "a@b.com" }, process.env.JWT_SECRET, {
      algorithm: "HS256",
      expiresIn: "-1s",
    });
    const resExpired = await fetch(`${baseUrl}/api/analyze/history`, {
      headers: { Authorization: `Bearer ${expired}` },
    });
    assert.equal(resExpired.status, 401);
  });

  it("validates auth registration/login payloads before DB queries", async () => {
    const regRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "A", email: "bad", password: "123" }),
    });
    assert.equal(regRes.status, 400);

    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "invalid", password: "" }),
    });
    assert.equal(loginRes.status, 400);
  });

  it("rejects non-numeric and out-of-range analysis IDs with 400", async () => {
    const token = makeToken();
    for (const badId of ["abc", "0", "-1", "1.5", "999999999999"]) {
      const getRes = await fetch(`${baseUrl}/api/analyze/${badId}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      assert.equal(getRes.status, 400, `GET /api/analyze/${badId} should return 400`);

      const delRes = await fetch(`${baseUrl}/api/analyze/${badId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      });
      assert.equal(delRes.status, 400, `DELETE /api/analyze/${badId} should return 400`);
    }
  });

  it("rejects disallowed upload extensions with 400", async () => {
    const token = makeToken();
    const form = new FormData();
    form.append("file", new Blob(["hello"], { type: "text/plain" }), "script.txt");

    const res = await fetch(`${baseUrl}/api/analyze/upload`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: form,
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.success, false);
  });

  it("rejects spoofed .exe failing MZ magic-byte check and cleans up quarantine", async () => {
    const token = makeToken();
    const beforeFiles = fs.existsSync(env.sampleStorageDir)
      ? fs.readdirSync(env.sampleStorageDir)
      : [];

    const form = new FormData();
    form.append(
      "file",
      new Blob(["echo fake executable content".repeat(10)], { type: "application/octet-stream" }),
      "spoofed.exe"
    );

    const res = await fetch(`${baseUrl}/api/analyze/upload`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: form,
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.match(body.message, /Invalid Windows PE file/i);

    const afterFiles = fs.existsSync(env.sampleStorageDir)
      ? fs.readdirSync(env.sampleStorageDir)
      : [];
    assert.deepEqual(afterFiles, beforeFiles, "Temporary spoofed upload must be deleted");
  });

  it("enforces rate limiting with 429 and Retry-After header", () => {
    const limiter = createRateLimiter({ windowMs: 60_000, max: 2, keyPrefix: "unit-rl" });
    let statusCode = 200;
    const headers = {};
    let nextCalled = 0;

    const req = { ip: "127.0.0.1" };
    const res = {
      setHeader: (k, v) => { headers[k] = v; },
      status: (code) => {
        statusCode = code;
        return { json: () => {} };
      },
    };
    const next = () => { nextCalled++; };

    limiter(req, res, next);
    limiter(req, res, next);
    limiter(req, res, next);

    assert.equal(nextCalled, 2);
    assert.equal(statusCode, 429);
    assert.ok(headers["Retry-After"]);
  });
});

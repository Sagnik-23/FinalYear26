import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, "..");

const {
  DESKTOP_CONFIG,
  buildContentSecurityPolicy,
  isAllowedExternalUrl,
  isTrustedSenderUrl,
  resolveAppIconPath,
  resolveRendererOrigin,
  resolveSafeRouteUrl,
} = await import(pathToFileURL(path.join(desktopRoot, "dist", "config.js")).href);

const { StubLocalAnalysisAgentManager } = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "agentContract.js")).href
);

describe("Electron security configuration", () => {
  it("enforces contextIsolation, nodeIntegration=false, sandbox=true and native frame in main.ts", () => {
    const mainSource = fs.readFileSync(path.join(desktopRoot, "src", "main.ts"), "utf8");
    assert.match(mainSource, /contextIsolation:\s*true/);
    assert.match(mainSource, /nodeIntegration:\s*false/);
    assert.match(mainSource, /sandbox:\s*true/);
    assert.match(mainSource, /webSecurity:\s*true/);
    assert.match(mainSource, /allowRunningInsecureContent:\s*false/);
    assert.doesNotMatch(mainSource, /frame:\s*false/);
    assert.match(mainSource, /setPermissionRequestHandler/);
    assert.match(mainSource, /will-navigate/);
    assert.match(mainSource, /setWindowOpenHandler/);
    assert.match(mainSource, /did-fail-load/);
    assert.match(mainSource, /Menu\.setApplicationMenu/);
    assert.match(mainSource, /const APP_USER_MODEL_ID = "com\.peguardian\.desktop"/);
    assert.match(mainSource, /app\.setAppUserModelId\(APP_USER_MODEL_ID\)/);
  });

  it("defines File, View, Help menu with dev-only reload/devtools controls", () => {
    const menuSource = fs.readFileSync(path.join(desktopRoot, "src", "menu.ts"), "utf8");
    assert.match(menuSource, /label:\s*"File"/);
    assert.match(menuSource, /label:\s*"View"/);
    assert.match(menuSource, /label:\s*"Help"/);
    assert.match(menuSource, /const isDev = !app\.isPackaged;/);
    assert.match(menuSource, /role:\s*"toggleDevTools"/);
    assert.match(menuSource, /isAllowedExternalUrl/);
  });

  it("exposes only narrow explicit methods in preload.ts", () => {
    const preloadSource = fs.readFileSync(path.join(desktopRoot, "src", "preload.ts"), "utf8");
    assert.match(preloadSource, /contextBridge\.exposeInMainWorld/);
    assert.doesNotMatch(preloadSource, /require\(["'](fs|child_process|os|path)["']\)/);
    assert.doesNotMatch(preloadSource, /ipcRenderer\.on\b/);
    assert.doesNotMatch(preloadSource, /Object\.assign\([^)]*ipcRenderer/);
  });

  it("uses http://localhost:3000 default dev origin matching backend CORS default", () => {
    assert.equal(DESKTOP_CONFIG.defaultDevUrl, "http://localhost:3000");
    assert.equal(DESKTOP_CONFIG.defaultRemoteApiOrigin, "http://localhost:5000");
  });

  it("allows only loopback http DESKTOP_DEV_URL", () => {
    const prev = process.env.DESKTOP_DEV_URL;
    try {
      process.env.DESKTOP_DEV_URL = "http://127.0.0.1:3000";
      assert.equal(resolveRendererOrigin().origin, "http://127.0.0.1:3000");

      process.env.DESKTOP_DEV_URL = "https://evil.example.com";
      assert.throws(() => resolveRendererOrigin());
    } finally {
      if (prev === undefined) delete process.env.DESKTOP_DEV_URL;
      else process.env.DESKTOP_DEV_URL = prev;
    }
  });

  it("validates internal menu routes against renderer origin", () => {
    assert.equal(
      resolveSafeRouteUrl("http://127.0.0.1:3000", "/dashboard"),
      "http://127.0.0.1:3000/dashboard"
    );
    assert.equal(
      resolveSafeRouteUrl("http://127.0.0.1:3000", "/upload"),
      "http://127.0.0.1:3000/upload"
    );
    assert.throws(() => resolveSafeRouteUrl("http://127.0.0.1:3000", "//evil.com"));
    assert.throws(() => resolveSafeRouteUrl("http://127.0.0.1:3000", "https://evil.com"));
    assert.throws(() => resolveSafeRouteUrl("http://127.0.0.1:3000", "javascript:alert(1)"));
  });

  it("resolves existing frontend favicon.ico as desktop window icon", () => {
    const iconPath = resolveAppIconPath();
    assert.ok(iconPath && iconPath.endsWith("favicon.ico"));
  });

  it("validates IPC sender origins and external URLs strictly", () => {
    assert.equal(isTrustedSenderUrl("http://127.0.0.1:3000/dashboard", "http://127.0.0.1:3000"), true);
    assert.equal(isTrustedSenderUrl("https://evil.example.com/", "http://127.0.0.1:3000"), false);
    assert.equal(isTrustedSenderUrl("", "http://127.0.0.1:3000"), false);

    assert.equal(isAllowedExternalUrl("https://example.com/docs"), true);
    assert.equal(isAllowedExternalUrl("http://example.com"), false);
    assert.equal(isAllowedExternalUrl("javascript:alert(1)"), false);
    assert.equal(isAllowedExternalUrl("file:///C:/Windows/System32/cmd.exe"), false);
  });

  it("builds a restrictive CSP without object-src or frame-ancestors wildcard", () => {
    const csp = buildContentSecurityPolicy("http://127.0.0.1:3000", "http://localhost:5000");
    assert.match(csp, /object-src 'none'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /connect-src[^;]*http:\/\/127\.0\.0\.1:3000/);
    assert.match(csp, /connect-src[^;]*http:\/\/localhost:5000/);
  });

  it("keeps StubLocalAnalysisAgentManager idle without executing samples", async () => {
    const stub = new StubLocalAnalysisAgentManager();
    await stub.start();
    assert.equal(stub.getStatus().state, "idle");
    assert.equal(stub.getStatus().transport, "not-started");
    const res = await stub.analyzeFile({
      requestId: "req-1",
      samplePath: "C:\\fake\\sample.exe",
      maxSizeBytes: 1024,
      timeoutMs: 1000,
    });
    assert.equal(res.status, "rejected");
    assert.equal(res.tempFileCleaned, true);
    await stub.stop();
  });
});

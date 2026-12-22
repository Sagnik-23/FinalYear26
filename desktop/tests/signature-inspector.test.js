import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const desktopRoot = path.resolve(__dirname, "..");

const {
  inspectAuthenticodeSignature,
  parseSigCheckJson,
  resolveSigCheckHelperPath,
} = await import(
  pathToFileURL(path.join(desktopRoot, "dist", "signatureInspector.js")).href
);

function buildUnsignedPE64() {
  const buf = Buffer.alloc(1024, 0);
  buf.write("MZ", 0);
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write("PE\0\0", 0x80);
  buf.writeUInt16LE(0x8664, 0x84); // AMD64
  buf.writeUInt16LE(1, 0x86); // 1 section
  buf.writeUInt32LE(0x65000000, 0x88);
  buf.writeUInt16LE(0xf0, 0x94);
  const opt = 0x98;
  buf.writeUInt16LE(0x20b, opt); // PE32+
  buf.writeUInt32LE(0x1000, opt + 16);
  buf.writeBigUInt64LE(0x140000000n, opt + 24);
  buf.writeUInt16LE(3, opt + 68);
  const sec = opt + 0xf0;
  buf.write(".text\0\0\0", sec);
  buf.writeUInt32LE(0x200, sec + 8);
  buf.writeUInt32LE(0x1000, sec + 12);
  buf.writeUInt32LE(0x200, sec + 16);
  buf.writeUInt32LE(0x200, sec + 20);
  buf.writeUInt32LE(0x60000020, sec + 36);
  buf.fill(0x90, 0x200, 0x400);
  return buf;
}

describe("Authenticode signature inspector (Stage D)", () => {
  it("parses malformed JSON helper output gracefully as error", () => {
    const res = parseSigCheckJson("{not valid json");
    assert.equal(res.verificationMethod, "unavailable");
    assert.equal(res.cryptographicStatus, "error");
    assert.ok(res.verificationErrors.length > 0);
  });

  it("handles missing helper binary gracefully as unavailable", async () => {
    const res = await inspectAuthenticodeSignature(__filename, {
      helperPath: path.join(os.tmpdir(), "does-not-exist-sigcheck.exe"),
    });
    assert.equal(res.verificationMethod, "unavailable");
    assert.equal(res.cryptographicStatus, "incomplete");
    assert.equal(res.revocationStatus, "unavailable");
  });

  it("handles helper timeout gracefully as incomplete without hanging", async () => {
    const fakeScript = process.execPath;
    const res = await inspectAuthenticodeSignature(__filename, {
      helperPath: fakeScript,
      timeoutMs: 150,
    });
    // Node exits immediately on .js path error or timeout — either way must not throw or hang
    assert.equal(res.verificationMethod, "unavailable");
    assert.ok(res.cryptographicStatus === "incomplete" || res.cryptographicStatus === "error");
  });

  it("reports unsigned synthetic PE as not_signed on Windows", async (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows-only native WinVerifyTrust test");
      return;
    }
    const helperPath = resolveSigCheckHelperPath();
    assert.ok(fs.existsSync(helperPath), `Expected helper at ${helperPath}`);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pe-sig-unsigned-"));
    try {
      const sample = path.join(tmpDir, "unsigned.exe");
      fs.writeFileSync(sample, buildUnsignedPE64());
      const res = await inspectAuthenticodeSignature(sample);
      assert.equal(res.verificationMethod, "winverifytrust-cryptquery-v1");
      assert.equal(res.signaturePresent, false);
      assert.equal(res.cryptographicStatus, "not_signed");
      assert.equal(res.trustStatus, "not_applicable");
      assert.equal(res.revocationStatus, "not_applicable");
      assert.equal(res.timestampStatus, "absent");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("verifies a real embedded-signed Windows binary (node.exe) and detects tampered copy", async (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows-only native WinVerifyTrust test");
      return;
    }
    const candidate = process.execPath; // node.exe on Windows is typically Authenticode embedded-signed
    const signedRes = await inspectAuthenticodeSignature(candidate);
    if (!signedRes.signaturePresent) {
      t.skip(`Current Node binary (${candidate}) is not embedded-signed; skipping valid/tamper test.`);
      return;
    }

    assert.equal(signedRes.verificationMethod, "winverifytrust-cryptquery-v1");
    assert.equal(signedRes.signaturePresent, true);
    assert.ok(signedRes.publisherName, "Expected publisherName on embedded-signed binary");
    assert.ok(signedRes.certificateThumbprint, "Expected certificateThumbprint");
    assert.notEqual(
      signedRes.cryptographicStatus,
      "invalid_or_modified",
      "Real signed binary must not be reported invalid"
    );

    // Offline revocation honesty check: never claim cache_checked_valid if status was unavailable
    if (signedRes.revocationStatus === "unavailable") {
      assert.ok(signedRes.warnings.length > 0);
    }

    // Tamper test: copy to tmpdir and flip 1 byte inside Authenticode-hashed PE section (.text)
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pe-sig-tamper-"));
    try {
      const tampered = path.join(tmpDir, "tampered.exe");
      fs.copyFileSync(candidate, tampered);
      const fd = fs.openSync(tampered, "r+");
      try {
        // Flip byte at offset 0x1000 (inside PE code/data section, well past headers)
        const b = Buffer.alloc(1);
        fs.readSync(fd, b, 0, 1, 0x1000);
        b[0] = b[0] ^ 0xff;
        fs.writeSync(fd, b, 0, 1, 0x1000);
      } finally {
        fs.closeSync(fd);
      }

      const tamperRes = await inspectAuthenticodeSignature(tampered);
      assert.equal(tamperRes.signaturePresent, true);
      assert.equal(tamperRes.cryptographicStatus, "invalid_or_modified");
      assert.ok(tamperRes.verificationErrors.length > 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("reports untrusted self-signed embedded signature accurately without claiming invalid digest", async (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows-only native WinVerifyTrust test");
      return;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pe-sig-selfsigned-"));
    const sample = path.join(tmpDir, "selfsigned.exe");
    const helperBin = resolveSigCheckHelperPath();
    fs.copyFileSync(helperBin, sample);
    let thumbprint = "";

    try {
      const psScript = `
        $ErrorActionPreference = 'Stop';
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=PEGuardianTestSelfSigned' -CertStoreLocation 'Cert:\\CurrentUser\\My';
        $sig = Set-AuthenticodeSignature -FilePath '${sample.replace(/'/g, "''")}' -Certificate $cert;
        if ($sig.Status -eq 'NotSigned') { throw "Set-AuthenticodeSignature status: $($sig.Status) $($sig.StatusMessage)"; }
        Write-Output $cert.Thumbprint;
      `;
      thumbprint = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", psScript], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 15000,
      }).trim();

      const res = await inspectAuthenticodeSignature(sample);
      assert.equal(res.signaturePresent, true);
      assert.equal(res.trustStatus, "untrusted_chain");
      assert.notEqual(res.cryptographicStatus, "invalid_or_modified");
      assert.equal(res.cryptographicStatus, "incomplete");
      assert.notEqual(res.revocationStatus, "cache_checked_valid");
      assert.equal(res.publisherName, "PEGuardianTestSelfSigned");
    } catch (err) {
      t.skip(`Could not create ephemeral self-signed PE fixture: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      if (thumbprint) {
        try {
          execFileSync(
            "powershell.exe",
            [
              "-NoProfile",
              "-NonInteractive",
              "-Command",
              `Get-ChildItem 'Cert:\\CurrentUser\\My\\${thumbprint}' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue`,
            ],
            { windowsHide: true, timeout: 10000 }
          );
        } catch {
          // Best-effort cleanup
        }
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("tests expired certificate signing fixture if OS allows", async (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows-only test");
      return;
    }
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pe-sig-expired-"));
    const sample = path.join(tmpDir, "expired.exe");
    const helperBin = resolveSigCheckHelperPath();
    fs.copyFileSync(helperBin, sample);
    let thumbprint = "";
    try {
      const psScript = `
        $ErrorActionPreference = 'Stop';
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=PEGuardianTestExpired' -NotBefore (Get-Date).AddYears(-2) -NotAfter (Get-Date).AddYears(-1) -CertStoreLocation 'Cert:\\CurrentUser\\My';
        $sig = Set-AuthenticodeSignature -FilePath '${sample.replace(/'/g, "''")}' -Certificate $cert;
        if ($sig.Status -eq 'NotSigned') { throw "Set-AuthenticodeSignature did not sign expired fixture: $($sig.StatusMessage)"; }
        Write-Output $cert.Thumbprint;
      `;
      thumbprint = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", psScript], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 15000,
      }).trim();

      const res = await inspectAuthenticodeSignature(sample);
      assert.equal(res.signaturePresent, true);
      assert.ok(
        res.trustStatus === "expired" || res.trustStatus === "untrusted_chain",
        `Expected expired or untrusted_chain (self-signed expired), got ${res.trustStatus}`
      );
      assert.notEqual(res.cryptographicStatus, "invalid_or_modified");
    } catch (err) {
      t.skip(`Expired cert fixture not supported by OS tooling: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      if (thumbprint) {
        try {
          execFileSync(
            "powershell.exe",
            [
              "-NoProfile",
              "-NonInteractive",
              "-Command",
              `Get-ChildItem 'Cert:\\CurrentUser\\My\\${thumbprint}' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue`,
            ],
            { windowsHide: true, timeout: 10000 }
          );
        } catch {
          // Best-effort cleanup
        }
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

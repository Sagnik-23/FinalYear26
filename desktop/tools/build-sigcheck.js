const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const desktopRoot = path.resolve(__dirname, "..");
const sourcePath = path.join(__dirname, "pe-guardian-sigcheck.cs");
const outDir = path.join(desktopRoot, "dist", "bin");
const outPath = path.join(outDir, "pe-guardian-sigcheck.exe");
const verifyOnly = process.argv.includes("--verify-only");

if (process.platform !== "win32") {
  if (verifyOnly) {
    console.warn("[sigcheck] Non-Windows host: skipping Windows helper verification.");
    process.exit(0);
  }
  console.warn(
    "[sigcheck] Non-Windows host detected; skipping compilation of pe-guardian-sigcheck.exe. Runtime will report verificationMethod='unavailable'."
  );
  process.exit(0);
}

if (verifyOnly) {
  if (!fs.existsSync(outPath)) {
    console.error(`[sigcheck] ERROR: Required Windows helper missing at ${outPath}.`);
    process.exit(1);
  }
  console.log(`[sigcheck] Verified Windows helper present at ${outPath}.`);
  process.exit(0);
}

const winDir = process.env.WINDIR || process.env.SystemRoot || "C:\\Windows";
const cscPath = path.join(winDir, "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe");

if (!fs.existsSync(cscPath)) {
  console.error(
    `[sigcheck] ERROR: Required .NET Framework C# compiler not found at ${cscPath}. Windows builds require pe-guardian-sigcheck.exe.`
  );
  process.exit(1);
}

fs.mkdirSync(outDir, { recursive: true });

try {
  execFileSync(
    cscPath,
    [
      "/nologo",
      "/target:exe",
      "/optimize+",
      "/platform:x64",
      `/out:${outPath}`,
      sourcePath,
    ],
    { stdio: "inherit", windowsHide: true }
  );
  if (!fs.existsSync(outPath)) {
    throw new Error(`Compiler exited 0 but output file was not created: ${outPath}`);
  }
  console.log(`[sigcheck] Built ${outPath}`);
} catch (err) {
  console.error(
    `[sigcheck] ERROR: Failed to compile pe-guardian-sigcheck.exe: ${
      err instanceof Error ? err.message : String(err)
    }`
  );
  process.exit(1);
}

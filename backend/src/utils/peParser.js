/*
|--------------------------------------------------------------------------
| Windows PE Parser & Static Feature Extractor (Phase 1 Hardened)
|--------------------------------------------------------------------------
*/

export const PARSER_VERSION = "1.1.0";

export const ENTROPY_THRESHOLDS = {
  PACKED_OVERALL: 7.0,
  HIGH_OVERALL: 7.1,
  HIGH_SECTION: 7.3,
};

const MAX_SECTIONS = 96; // Windows loader limit
const MAX_IMPORT_DESCRIPTORS = 256;
const MAX_IMPORTS_PER_DLL = 500;
const MAX_TOTAL_IMPORTS = 5000;
const MIN_REASONABLE_TIMESTAMP = Date.UTC(1990, 0, 1) / 1000;

const MACHINE_TYPES = {
  0x014c: "IMAGE_FILE_MACHINE_I386 (x86 32-bit)",
  0x8664: "IMAGE_FILE_MACHINE_AMD64 (x64 64-bit)",
  0x0200: "IMAGE_FILE_MACHINE_IA64 (Intel Itanium)",
  0x01c0: "IMAGE_FILE_MACHINE_ARM (ARM little endian)",
  0x01c4: "IMAGE_FILE_MACHINE_ARMNT (ARM Thumb-2)",
  0xaa64: "IMAGE_FILE_MACHINE_ARM64 (ARM64 little endian)",
};

const SUBSYSTEM_TYPES = {
  1: "Native / Driver",
  2: "Windows GUI",
  3: "Windows CUI (Console)",
  7: "POSIX CUI",
  9: "Windows CE GUI",
  10: "EFI Application",
  11: "EFI Boot Service Driver",
  12: "EFI Runtime Driver",
  14: "Xbox",
};

const SUSPICIOUS_APIS = {
  // Process Injection & Memory Manipulation
  VirtualAlloc: { category: "Memory Allocation", severity: "high", weight: 25 },
  VirtualAllocEx: { category: "Remote Process Injection", severity: "high", weight: 30 },
  VirtualProtect: { category: "Memory Protection Alteration", severity: "high", weight: 25 },
  VirtualProtectEx: { category: "Remote Memory Protection Alteration", severity: "high", weight: 30 },
  WriteProcessMemory: { category: "Process Injection / Memory Modification", severity: "critical", weight: 35 },
  ReadProcessMemory: { category: "Process Snooping / Dump", severity: "medium", weight: 15 },
  CreateRemoteThread: { category: "Remote Code Execution / Injection", severity: "critical", weight: 35 },
  CreateRemoteThreadEx: { category: "Remote Code Execution / Injection", severity: "critical", weight: 35 },
  NtCreateThreadEx: { category: "Undocumented Thread Injection", severity: "critical", weight: 40 },
  QueueUserAPC: { category: "APC Queue Injection", severity: "high", weight: 30 },
  SetThreadContext: { category: "Thread Hijacking", severity: "critical", weight: 35 },
  GetThreadContext: { category: "Thread Context Snooping", severity: "medium", weight: 15 },

  // Execution & Persistence
  WinExec: { category: "Process Execution", severity: "high", weight: 20 },
  ShellExecuteA: { category: "Shell Execution", severity: "high", weight: 20 },
  ShellExecuteW: { category: "Shell Execution", severity: "high", weight: 20 },
  ShellExecuteExA: { category: "Shell Execution", severity: "high", weight: 20 },
  ShellExecuteExW: { category: "Shell Execution", severity: "high", weight: 20 },
  CreateProcessA: { category: "Process Creation", severity: "medium", weight: 15 },
  CreateProcessW: { category: "Process Creation", severity: "medium", weight: 15 },
  CreateProcessInternalW: { category: "Low-level Process Creation", severity: "high", weight: 25 },

  // Anti-Debugging & Evasion
  IsDebuggerPresent: { category: "Anti-Debugging", severity: "medium", weight: 15 },
  CheckRemoteDebuggerPresent: { category: "Anti-Debugging", severity: "medium", weight: 15 },
  NtQueryInformationProcess: { category: "Anti-Debugging / Process Snooping", severity: "high", weight: 25 },
  OutputDebugStringA: { category: "Debug String Obfuscation", severity: "low", weight: 5 },

  // Hooking & Keylogging
  SetWindowsHookExA: { category: "Keylogging / Window Hooking", severity: "high", weight: 30 },
  SetWindowsHookExW: { category: "Keylogging / Window Hooking", severity: "high", weight: 30 },
  GetAsyncKeyState: { category: "Keylogging", severity: "high", weight: 25 },
  GetKeyState: { category: "Keylogging", severity: "medium", weight: 15 },

  // Network & Communication
  InternetOpenA: { category: "HTTP/Network Connection", severity: "medium", weight: 15 },
  InternetOpenUrlA: { category: "C2 / URL Downloader", severity: "high", weight: 25 },
  URLDownloadToFileA: { category: "Payload Dropper / Downloader", severity: "high", weight: 30 },
  URLDownloadToFileW: { category: "Payload Dropper / Downloader", severity: "high", weight: 30 },
  WSAStartup: { category: "Raw Socket Network", severity: "low", weight: 10 },
  connect: { category: "Socket Connection", severity: "medium", weight: 15 },

  // Crypto & Ransomware indicators
  CryptEncrypt: { category: "Cryptographic Encryption (Ransomware indicator)", severity: "medium", weight: 20 },
  CryptDecrypt: { category: "Cryptographic Decryption", severity: "medium", weight: 15 },
  CryptGenKey: { category: "Crypto Key Generation", severity: "medium", weight: 15 },
};

/*
|--------------------------------------------------------------------------
| Validate PE Magic Bytes & Minimum Structure
|--------------------------------------------------------------------------
*/
export const validatePEBuffer = (buffer) => {
  if (!Buffer.isBuffer(buffer) || buffer.length < 64) {
    return {
      valid: false,
      reason: "File too small to be a valid Windows PE file (minimum 64 bytes).",
    };
  }

  // DOS header magic: 'MZ' (0x4D 0x5A)
  if (buffer[0] !== 0x4d || buffer[1] !== 0x5a) {
    return {
      valid: false,
      reason: "Invalid DOS Header signature (expected 'MZ' magic bytes).",
    };
  }

  const peOffset = buffer.readUInt32LE(0x3c);
  if (peOffset < 0x40 || peOffset > buffer.length - 24) {
    return {
      valid: false,
      reason: "Invalid PE header pointer (e_lfanew out of bounds).",
    };
  }

  // NT signature: 'PE\0\0'
  const peSignature = buffer.readUInt32LE(peOffset);
  if (peSignature !== 0x00004550) {
    return {
      valid: false,
      reason: "Invalid PE Header signature (expected 'PE\\0\\0').",
    };
  }

  return { valid: true, peOffset };
};

/*
|--------------------------------------------------------------------------
| Calculate Shannon Entropy (0.00 - 8.00)
|--------------------------------------------------------------------------
*/
export const calculateEntropy = (buffer) => {
  if (!buffer || buffer.length === 0) return 0;
  const frequency = new Uint32Array(256);
  for (let i = 0; i < buffer.length; i++) {
    frequency[buffer[i]]++;
  }
  let entropy = 0;
  const len = buffer.length;
  for (let i = 0; i < 256; i++) {
    if (frequency[i] === 0) continue;
    const p = frequency[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
};

/*
|--------------------------------------------------------------------------
| Helper: RVA to File Offset Converter (Strict Raw Bounds)
|--------------------------------------------------------------------------
*/
const rvaToFileOffset = (rva, sections, bufferLength) => {
  if (!Number.isFinite(rva) || rva < 0) return null;

  for (const sec of sections) {
    if (sec.rawSize <= 0 || sec.pointerToRawData <= 0 || sec.pointerToRawData >= bufferLength) {
      continue;
    }
    const availableRaw = Math.min(sec.rawSize, bufferLength - sec.pointerToRawData);
    const secStart = sec.virtualAddress;
    const secEnd = secStart + availableRaw;
    if (rva >= secStart && rva < secEnd) {
      const offset = sec.pointerToRawData + (rva - secStart);
      if (offset >= 0 && offset < bufferLength) {
        return offset;
      }
    }
  }
  return null;
};

/*
|--------------------------------------------------------------------------
| Helper: Read Printable Null-Terminated ASCII String (capped at 255 chars)
|--------------------------------------------------------------------------
*/
const readAsciiString = (buffer, offset, maxLength = 255) => {
  if (offset === null || offset < 0 || offset >= buffer.length) return "";
  const cappedMax = Math.min(maxLength, 255);
  let end = offset;
  while (end < buffer.length && end - offset < cappedMax) {
    const byte = buffer[end];
    if (byte === 0) break;
    // Stop at non-printable ASCII bytes from corrupted/crafted import names
    if (byte < 0x20 || byte > 0x7e) break;
    end++;
  }
  return buffer.toString("ascii", offset, end);
};

/*
|--------------------------------------------------------------------------
| Parse PE Binary Structure (PE32 & PE32+)
|--------------------------------------------------------------------------
*/
export const parsePEBinary = (buffer) => {
  const validation = validatePEBuffer(buffer);
  if (!validation.valid) {
    throw new Error(validation.reason);
  }

  const peOffset = validation.peOffset;
  const indicators = [];
  let suspiciousScore = 0;

  // COFF / File Header (20 bytes starting at peOffset + 4)
  const fileHeaderOffset = peOffset + 4;
  const machine = buffer.readUInt16LE(fileHeaderOffset);
  const declaredSections = buffer.readUInt16LE(fileHeaderOffset + 2);
  const timeDateStamp = buffer.readUInt32LE(fileHeaderOffset + 4);
  const sizeOfOptionalHeader = buffer.readUInt16LE(fileHeaderOffset + 16);

  const maxReasonableTimestamp = Math.floor(Date.now() / 1000) + 365 * 24 * 60 * 60;
  let compileTime = null;
  if (timeDateStamp >= MIN_REASONABLE_TIMESTAMP && timeDateStamp <= maxReasonableTimestamp) {
    compileTime = new Date(timeDateStamp * 1000);
  } else {
    indicators.push({
      type: "timestamp_anomaly",
      severity: "low",
      description: `Unusual or zeroed COFF TimeDateStamp (0x${timeDateStamp.toString(16)}). Possible timestomping or stripped metadata.`,
    });
  }

  const machineType = MACHINE_TYPES[machine] || `Unknown Architecture (0x${machine.toString(16)})`;

  // Optional Header (bounds-checked)
  let is64Bit = false;
  let entryPointRva = 0;
  let imageBase = 0n;
  let subsystem = "Unknown";
  let importDirRva = 0;
  let importDirSize = 0;
  let exportDirRva = 0;
  let exportDirSize = 0;

  const optionalHeaderOffset = fileHeaderOffset + 20;
  const hasOptionalHeader =
    sizeOfOptionalHeader >= 2 && optionalHeaderOffset <= buffer.length - sizeOfOptionalHeader;

  if (hasOptionalHeader) {
    const magic = buffer.readUInt16LE(optionalHeaderOffset);
    if (magic === 0x20b) {
      is64Bit = true;
    } else if (magic === 0x10b) {
      is64Bit = false;
    } else {
      indicators.push({
        type: "malformed_header",
        severity: "low",
        description: `Unrecognized Optional Header magic (0x${magic.toString(16)}).`,
      });
    }

    if (sizeOfOptionalHeader >= 20) {
      entryPointRva = buffer.readUInt32LE(optionalHeaderOffset + 16);
    }

    if (is64Bit) {
      if (sizeOfOptionalHeader >= 32) {
        imageBase = buffer.readBigUInt64LE(optionalHeaderOffset + 24);
      }
      if (sizeOfOptionalHeader >= 70) {
        const sub = buffer.readUInt16LE(optionalHeaderOffset + 68);
        subsystem = SUBSYSTEM_TYPES[sub] || `Other (${sub})`;
      }
      if (sizeOfOptionalHeader >= 128) {
        exportDirRva = buffer.readUInt32LE(optionalHeaderOffset + 112);
        exportDirSize = buffer.readUInt32LE(optionalHeaderOffset + 116);
        importDirRva = buffer.readUInt32LE(optionalHeaderOffset + 120);
        importDirSize = buffer.readUInt32LE(optionalHeaderOffset + 124);
      }
    } else {
      if (sizeOfOptionalHeader >= 32) {
        imageBase = BigInt(buffer.readUInt32LE(optionalHeaderOffset + 28));
      }
      if (sizeOfOptionalHeader >= 70) {
        const sub = buffer.readUInt16LE(optionalHeaderOffset + 68);
        subsystem = SUBSYSTEM_TYPES[sub] || `Other (${sub})`;
      }
      if (sizeOfOptionalHeader >= 112) {
        exportDirRva = buffer.readUInt32LE(optionalHeaderOffset + 96);
        exportDirSize = buffer.readUInt32LE(optionalHeaderOffset + 100);
        importDirRva = buffer.readUInt32LE(optionalHeaderOffset + 104);
        importDirSize = buffer.readUInt32LE(optionalHeaderOffset + 108);
      }
    }
  } else if (sizeOfOptionalHeader > 0) {
    indicators.push({
      type: "malformed_header",
      severity: "medium",
      description: "Optional Header size extends beyond file boundary.",
    });
    suspiciousScore += 10;
  }

  // Section Headers (immediately after Optional Header, 40 bytes each)
  const sectionTableOffset = optionalHeaderOffset + sizeOfOptionalHeader;
  const sectionCountToParse = Math.min(declaredSections, MAX_SECTIONS);
  if (declaredSections > MAX_SECTIONS) {
    indicators.push({
      type: "malformed_header",
      severity: "medium",
      description: `Declared section count (${declaredSections}) exceeds Windows loader limit (${MAX_SECTIONS}); truncated.`,
    });
    suspiciousScore += 15;
  }

  const sections = [];
  for (let i = 0; i < sectionCountToParse; i++) {
    const secOffset = sectionTableOffset + i * 40;
    if (secOffset > buffer.length - 40) break;

    const rawName = readAsciiString(buffer, secOffset, 8).trim();
    const name = rawName || `.sec_${i}`;
    const virtualSize = buffer.readUInt32LE(secOffset + 8);
    const virtualAddress = buffer.readUInt32LE(secOffset + 12);
    const rawSize = buffer.readUInt32LE(secOffset + 16);
    const pointerToRawData = buffer.readUInt32LE(secOffset + 20);
    const characteristics = buffer.readUInt32LE(secOffset + 36);

    // Compute section entropy strictly within buffer bounds
    let sectionEntropy = 0;
    if (pointerToRawData > 0 && rawSize > 0 && pointerToRawData < buffer.length) {
      const endOffset = Math.min(pointerToRawData + rawSize, buffer.length);
      if (endOffset > pointerToRawData) {
        const sectionSlice = buffer.subarray(pointerToRawData, endOffset);
        sectionEntropy = calculateEntropy(sectionSlice);
      }
    }

    const charFlags = [];
    if (characteristics & 0x00000020) charFlags.push("CODE");
    if (characteristics & 0x00000040) charFlags.push("INITIALIZED_DATA");
    if (characteristics & 0x00000080) charFlags.push("UNINITIALIZED_DATA");
    if (characteristics & 0x20000000) charFlags.push("EXECUTE");
    if (characteristics & 0x40000000) charFlags.push("READ");
    if (characteristics & 0x80000000) charFlags.push("WRITE");

    sections.push({
      name: name.slice(0, 100),
      virtualSize,
      rawSize,
      entropy: sectionEntropy,
      characteristics: charFlags.join(" | ") || "NONE",
      rawCharacteristics: characteristics,
      virtualAddress,
      pointerToRawData,
      isExecutable: (characteristics & 0x20000000) !== 0,
      isWritable: (characteristics & 0x80000000) !== 0,
    });
  }

  // Parse Import Table (bounded to protect against malformed / cyclic PE structures)
  const imports = [];
  if (importDirRva > 0 && importDirSize > 0) {
    let importDescOffset = rvaToFileOffset(importDirRva, sections, buffer.length);
    let descriptorCount = 0;

    while (
      importDescOffset !== null &&
      importDescOffset <= buffer.length - 20 &&
      descriptorCount < MAX_IMPORT_DESCRIPTORS &&
      imports.length < MAX_TOTAL_IMPORTS
    ) {
      const originalFirstThunk = buffer.readUInt32LE(importDescOffset);
      const nameRva = buffer.readUInt32LE(importDescOffset + 12);
      const firstThunk = buffer.readUInt32LE(importDescOffset + 16);

      if (originalFirstThunk === 0 && nameRva === 0 && firstThunk === 0) {
        break;
      }

      const dllNameOffset = rvaToFileOffset(nameRva, sections, buffer.length);
      const parsedDllName = dllNameOffset !== null ? readAsciiString(buffer, dllNameOffset, 255) : "";
      const dllName = parsedDllName || "Unknown.dll";

      const thunkRva = originalFirstThunk !== 0 ? originalFirstThunk : firstThunk;
      let thunkOffset = rvaToFileOffset(thunkRva, sections, buffer.length);

      if (thunkOffset !== null && thunkOffset < buffer.length) {
        let funcIdx = 0;
        const entryWidth = is64Bit ? 8 : 4;

        while (
          thunkOffset <= buffer.length - entryWidth &&
          funcIdx < MAX_IMPORTS_PER_DLL &&
          imports.length < MAX_TOTAL_IMPORTS
        ) {
          let isOrdinal = false;
          let functionName = "";

          if (is64Bit) {
            const thunkVal = buffer.readBigUInt64LE(thunkOffset);
            if (thunkVal === 0n) break;
            if (thunkVal & 0x8000000000000000n) {
              isOrdinal = true;
              functionName = `Ordinal_${Number(thunkVal & 0xffffn)}`;
            } else {
              const hintNameOffset = rvaToFileOffset(
                Number(thunkVal & 0x7fffffffn),
                sections,
                buffer.length
              );
              if (hintNameOffset !== null && hintNameOffset + 2 < buffer.length) {
                functionName = readAsciiString(buffer, hintNameOffset + 2, 255);
              }
            }
          } else {
            const thunkVal = buffer.readUInt32LE(thunkOffset);
            if (thunkVal === 0) break;
            if (thunkVal & 0x80000000) {
              isOrdinal = true;
              functionName = `Ordinal_${thunkVal & 0xffff}`;
            } else {
              const hintNameOffset = rvaToFileOffset(
                thunkVal & 0x7fffffff,
                sections,
                buffer.length
              );
              if (hintNameOffset !== null && hintNameOffset + 2 < buffer.length) {
                functionName = readAsciiString(buffer, hintNameOffset + 2, 255);
              }
            }
          }

          if (functionName) {
            imports.push({
              dllName: dllName.slice(0, 255),
              functionName: functionName.slice(0, 255),
              isOrdinal,
              isSuspicious: SUSPICIOUS_APIS[functionName] ? 1 : 0,
            });
          }

          thunkOffset += entryWidth;
          funcIdx++;
        }
      }

      importDescOffset += 20;
      descriptorCount++;
    }
  }

  // Indicators & Risk Heuristics Evaluation
  const overallEntropy = calculateEntropy(buffer);
  if (overallEntropy > ENTROPY_THRESHOLDS.HIGH_OVERALL) {
    indicators.push({
      type: "entropy",
      severity: "high",
      description: `High overall file entropy (${overallEntropy}/8.0). High probability of packed/encrypted binary payload.`,
    });
    suspiciousScore += 30;
  }

  for (const sec of sections) {
    if (sec.entropy > ENTROPY_THRESHOLDS.HIGH_SECTION) {
      indicators.push({
        type: "section_entropy",
        severity: "high",
        description: `Section ${sec.name} has suspicious entropy of ${sec.entropy}, indicating packed bytecode or payload shellcode.`,
      });
      suspiciousScore += 20;
    }

    if (sec.isExecutable && sec.isWritable) {
      indicators.push({
        type: "wx_section",
        severity: "critical",
        description: `Section ${sec.name} is both WRITABLE and EXECUTABLE (W^X violation), commonly used for code injection & unpacking stubs.`,
      });
      suspiciousScore += 35;
    }
  }

  const detectedApis = new Set();
  for (const imp of imports) {
    const apiMeta = SUSPICIOUS_APIS[imp.functionName];
    if (apiMeta && !detectedApis.has(imp.functionName)) {
      detectedApis.add(imp.functionName);
      indicators.push({
        type: "suspicious_api",
        severity: apiMeta.severity,
        description: `Imported API '${imp.functionName}' from ${imp.dllName} (${apiMeta.category}).`,
      });
      suspiciousScore += apiMeta.weight;
    }
  }

  const normalizedScore = Math.min(Math.max(suspiciousScore, 0), 100);

  return {
    entryPoint: `0x${entryPointRva.toString(16)}`,
    imageBase: `0x${imageBase.toString(16)}`,
    machineType,
    subsystem,
    is64Bit,
    hasExports: exportDirRva > 0 && exportDirSize > 0,
    sections,
    imports,
    indicators,
    entropy: overallEntropy,
    suspiciousScore: normalizedScore,
    isPacked:
      overallEntropy > ENTROPY_THRESHOLDS.PACKED_OVERALL ||
      sections.some((s) => s.entropy > ENTROPY_THRESHOLDS.HIGH_SECTION),
    isSuspicious: normalizedScore >= 40,
    compileTime,
  };
};

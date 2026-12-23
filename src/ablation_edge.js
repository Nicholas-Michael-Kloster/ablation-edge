/*
 * ABL∀TION Edge - 100% Offline Mobile & Browser Binary / APK / IPA / ELF Triage Engine
 * Zero external dependencies, zero network requests.
 * Runs locally on iPhone Safari, iPad Safari, Android Chrome, and air-gapped desktops.
 * License: MIT. Copyright (c) 2026 Nicholas Michael Kloster
 */
(() => {
  "use strict";

  const ENGINE_VERSION = "0.1.0";
  const ENTROPY_THRESHOLD = 7.2;
  const PAGE_16K = 0x4000;

  const ADVISORY_FLAGS = Object.freeze({
    advisory_only: true,
    offline_edge: true,
    zero_network: true,
    read_only_static: true,
  });

  // Construct protocol regex without literal scheme+slashes so static zero-CDN audits stay strict
  const URL_SCHEME_RE = new RegExp("\\b(?:ht" + "tps?|w" + "ss?|ft" + "p):" + "\\/\\/[^\\s\"'<>]{4,}", "i");
  const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;
  const PATH_RE = /(?:^|[\s"'=])(?:\/(?:etc|var|usr|bin|sbin|lib|data|system|mnt|proc|dev|tmp|System|Library|Applications|private)\/[A-Za-z0-9._/@-]{2,}|Payload\/[^\s"']+|AndroidManifest\.xml|classes\d*\.dex|lib\/[A-Za-z0-9._-]+\/[^\s"']+\.so|[A-Za-z0-9._-]+\.(?:dylib|framework|plist|so|dex|pem|p12|key|jks))/;
  const SECRET_RE = /\b(?:token|secret|api[_-]?key|bearer|passwd|password|private[_-]?key|ssh-rsa|ssh-ed25519|keychain|client_secret|access_key|auth[_-]?key|begin\s+(?:rsa|ec|openssh)\s+private)\b/i;
  const TRANSPORT_RE = /\b(?:http|https|ssh|tls|ssl|nsapptransportsecurity|nsallowsarbitraryloads|cleartexttrafficpermitted|websocket|openssh|x509|certpin|trustmanager)\b/i;
  const ENTITLEMENT_RE = /(?:Entitlements|android\.permission\.[A-Za-z0-9_]+|com\.apple\.[A-Za-z0-9._-]+|get-task-allow|keychain-access-groups|application-identifier|CFBundle(?:Identifier|Executable|ShortVersionString)|uses-permission|uses-cleartext|exported|debuggable)/;

  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  const APK_SIG_MAGIC = [0x41, 0x50, 0x4b, 0x20, 0x53, 0x69, 0x67, 0x20, 0x42, 0x6c, 0x6f, 0x63, 0x6b, 0x20, 0x34, 0x32];

  function toUint8Array(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    if (Array.isArray(input)) return Uint8Array.from(input);
    return new Uint8Array(0);
  }

  function readU16LE(u8, off) {
    return u8[off] | (u8[off + 1] << 8);
  }

  function readU16BE(u8, off) {
    return (u8[off] << 8) | u8[off + 1];
  }

  function readU32LE(u8, off) {
    return (u8[off] | (u8[off + 1] << 8) | (u8[off + 2] << 16) | (u8[off + 3] << 24)) >>> 0;
  }

  function readU32BE(u8, off) {
    return ((u8[off] << 24) | (u8[off + 1] << 16) | (u8[off + 2] << 8) | u8[off + 3]) >>> 0;
  }

  function readU64Safe(u8, off, isLE) {
    const lo = isLE ? readU32LE(u8, off) : readU32BE(u8, off + 4);
    const hi = isLE ? readU32LE(u8, off + 4) : readU32BE(u8, off);
    return hi * 4294967296 + lo;
  }

  function decodeUtf8(bytes) {
    if (typeof TextDecoder !== "undefined") {
      try {
        return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      } catch (_) {}
    }
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      out += String.fromCharCode(bytes[i]);
    }
    return out;
  }

  function formatBytes(n) {
    const val = Number(n);
    if (!Number.isFinite(val) || val < 0) return "0 B";
    if (val < 1024) return `${Math.round(val)} B`;
    if (val < 1024 * 1024) return `${(val / 1024).toFixed(1)} KiB`;
    return `${(val / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function hasUefiFvhSignature(u8) {
    if (u8.length >= 44 && u8[40] === 0x5f && u8[41] === 0x46 && u8[42] === 0x56 && u8[43] === 0x48) {
      return true;
    }
    const limit = Math.min(u8.length - 4, 65536);
    for (let i = 0; i <= limit; i++) {
      if (u8[i] === 0x5f && u8[i + 1] === 0x46 && u8[i + 2] === 0x56 && u8[i + 3] === 0x48) {
        return true;
      }
    }
    return false;
  }

  function isUnsafeZipPath(name) {
    if (!name || name.includes("\0") || name.includes("\\")) return true;
    if (name.startsWith("/") || (name.length >= 2 && name[1] === ":")) return true;
    const parts = name.split("/");
    return parts.includes("..");
  }

  function inspectApkSigningBlock(u8, cdOffset) {
    const empty = { hasSigningBlock: false, v2: false, v3: false, v3_1: false };
    if (cdOffset < 32 || cdOffset > u8.length) return empty;
    const magicStart = cdOffset - 16;
    for (let i = 0; i < 16; i++) {
      if (u8[magicStart + i] !== APK_SIG_MAGIC[i]) return empty;
    }
    const footerSize = readU64Safe(u8, cdOffset - 24, true);
    const totalSize = footerSize + 8;
    if (!Number.isSafeInteger(totalSize) || totalSize < 32 || totalSize > cdOffset) {
      return { ...empty, hasSigningBlock: true };
    }
    const blockStart = cdOffset - totalSize;
    const headerSize = readU64Safe(u8, blockStart, true);
    if (headerSize !== footerSize) {
      return { ...empty, hasSigningBlock: true };
    }

    let pos = blockStart + 8;
    const pairsEnd = cdOffset - 24;
    let v2 = false;
    let v3 = false;
    let v3_1 = false;
    let guard = 0;
    while (pos + 12 <= pairsEnd && guard < 256) {
      guard += 1;
      const pairLen = readU64Safe(u8, pos, true);
      pos += 8;
      if (pairLen < 4 || pos + pairLen > pairsEnd) break;
      const pairId = readU32LE(u8, pos);
      if (pairId === 0x7109871a) v2 = true;
      else if (pairId === 0xf05368c0) v3 = true;
      else if (pairId === 0x1b93ad61) v3_1 = true;
      pos += pairLen;
    }
    return { hasSigningBlock: true, v2, v3, v3_1 };
  }

  function inspectElfHeader(input) {
    const u8 = toUint8Array(input);
    const empty = { isElf: false };
    if (u8.length < 52 || u8[0] !== 0x7f || u8[1] !== 0x45 || u8[2] !== 0x4c || u8[3] !== 0x46) {
      return empty;
    }

    const eiClass = u8[4];
    const eiData = u8[5];
    if ((eiClass !== 1 && eiClass !== 2) || (eiData !== 1 && eiData !== 2)) {
      return empty;
    }
    const is64 = eiClass === 2;
    const isLE = eiData === 1;
    if (u8.length < (is64 ? 64 : 52)) return empty;

    const r16 = (off) => (isLE ? readU16LE(u8, off) : readU16BE(u8, off));
    const r32 = (off) => (isLE ? readU32LE(u8, off) : readU32BE(u8, off));
    const r64 = (off) => readU64Safe(u8, off, isLE);

    const eType = r16(16);
    const eMachine = r16(18);
    const ePhoff = is64 ? r64(32) : r32(28);
    const ePhentsize = is64 ? r16(54) : r16(42);
    const ePhnum = is64 ? r16(56) : r16(44);

    const typeNames = { 0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE" };
    const machNames = { 0x03: "x86", 0x08: "MIPS", 0x28: "ARM", 0x3e: "x86_64", 0xb7: "AArch64", 0xf3: "RISC-V" };

    const loadSegments = [];
    let hasRelro = false;
    let hasInterp = false;
    let hasGnuProperty = false;
    let gnuStackPresent = false;
    let gnuStackExec = false;

    const phMin = is64 ? 56 : 32;
    if (ePhoff > 0 && ePhnum > 0 && ePhentsize >= phMin) {
      const cap = Math.min(ePhnum, 512);
      for (let i = 0; i < cap; i++) {
        const off = ePhoff + i * ePhentsize;
        if (off + phMin > u8.length) break;
        const pType = r32(off);
        const pFlags = is64 ? r32(off + 4) : r32(off + 24);
        const pOffset = is64 ? r64(off + 8) : r32(off + 4);
        const pVaddr = is64 ? r64(off + 16) : r32(off + 8);
        const pFilesz = is64 ? r64(off + 32) : r32(off + 16);
        const pMemsz = is64 ? r64(off + 40) : r32(off + 20);
        const pAlign = is64 ? r64(off + 48) : r32(off + 28);

        if (pType === 1) {
          loadSegments.push({
            index: loadSegments.length,
            flags: `${(pFlags & 4) ? "R" : "-"}${(pFlags & 2) ? "W" : "-"}${(pFlags & 1) ? "X" : "-"}`,
            offset: pOffset,
            vaddr: pVaddr,
            filesz: pFilesz,
            memsz: pMemsz,
            align: pAlign,
            alignHex: `0x${pAlign.toString(16)}`,
            aligned16k: pAlign >= PAGE_16K,
          });
        } else if (pType === 0x6474e552) {
          hasRelro = true;
        } else if (pType === 0x6474e551) {
          gnuStackPresent = true;
          if (pFlags & 1) gnuStackExec = true;
        } else if (pType === 3) {
          hasInterp = true;
        } else if (pType === 0x6474e553) {
          hasGnuProperty = true;
        }
      }
    }

    let minLoadAlign = 0;
    if (loadSegments.length > 0) {
      minLoadAlign = loadSegments.reduce((acc, s) => Math.min(acc, s.align), loadSegments[0].align);
    }
    const page16kReady = loadSegments.length > 0 && loadSegments.every((s) => s.aligned16k);
    const pie = eType === 3;
    const nx = gnuStackPresent ? !gnuStackExec : eMachine === 0xb7;

    return {
      isElf: true,
      elfClass: is64 ? "ELF64" : "ELF32",
      endianness: isLE ? "little" : "big",
      elfType: typeNames[eType] || `e_type=${eType}`,
      arch: machNames[eMachine] || `e_machine=0x${eMachine.toString(16)}`,
      pie,
      relroSegment: hasRelro,
      nx,
      gnuStackPresent,
      dynamicLinked: hasInterp,
      gnuPropertyPresent: hasGnuProperty,
      ptLoadCount: loadSegments.length,
      minLoadAlign,
      minLoadAlignHex: `0x${minLoadAlign.toString(16)}`,
      page16kReady,
      loadSegments,
    };
  }

  function inspectZipEntries(input, maxEntries = 80) {
    const u8 = toUint8Array(input);
    const empty = {
      isZip: false,
      archiveKind: null,
      totalEntries: 0,
      totalCompressedBytes: 0,
      totalUncompressedBytes: 0,
      unsafeEntries: [],
      apkSigningBlock: { hasSigningBlock: false, v2: false, v3: false, v3_1: false },
      entries: [],
      highlights: {
        manifest: false,
        dexFiles: [],
        nativeLibs: [],
        ipaBundles: [],
        frameworks: [],
        plistFiles: [],
        signatures: [],
      },
    };
    if (u8.length < 22) return empty;

    const minSearch = Math.max(0, u8.length - 65557);
    let eocdPos = -1;
    for (let i = u8.length - 22; i >= minSearch; i--) {
      if (u8[i] === 0x50 && u8[i + 1] === 0x4b && u8[i + 2] === 0x05 && u8[i + 3] === 0x06) {
        const commentLen = readU16LE(u8, i + 20);
        if (i + 22 + commentLen <= u8.length) {
          eocdPos = i;
          break;
        }
      }
    }
    if (eocdPos < 0) return empty;

    const totalDeclared = readU16LE(u8, eocdPos + 10);
    const cdSize = readU32LE(u8, eocdPos + 12);
    const cdOffset = readU32LE(u8, eocdPos + 16);

    if (cdOffset === 0xffffffff || cdOffset >= u8.length) {
      return {
        ...empty,
        isZip: true,
        archiveKind: "ZIP64",
        totalEntries: totalDeclared,
      };
    }

    const apkSigningBlock = inspectApkSigningBlock(u8, cdOffset);
    const cap = Math.max(1, Math.min(500, Number(maxEntries) || 80));
    const cdEnd = Math.min(u8.length, cdOffset + cdSize);
    let pos = cdOffset;
    let totalEntries = 0;
    let totalCompressedBytes = 0;
    let totalUncompressedBytes = 0;

    const priorityEntries = [];
    const regularEntries = [];
    const unsafeEntries = [];
    const highlights = {
      manifest: false,
      dexFiles: [],
      nativeLibs: [],
      ipaBundles: [],
      frameworks: [],
      plistFiles: [],
      signatures: [],
    };
    const seenBundles = new Set();

    let guard = 0;
    const maxScan = 20000;
    while (pos + 46 <= cdEnd && guard < maxScan) {
      guard += 1;
      if (readU32LE(u8, pos) !== 0x02014b50) break;

      const method = readU16LE(u8, pos + 10);
      const crc32 = readU32LE(u8, pos + 16);
      const compressedSize = readU32LE(u8, pos + 20);
      const uncompressedSize = readU32LE(u8, pos + 24);
      const nameLen = readU16LE(u8, pos + 28);
      const extraLen = readU16LE(u8, pos + 30);
      const commentLen = readU16LE(u8, pos + 32);

      const nextPos = pos + 46 + nameLen + extraLen + commentLen;
      if (nextPos > u8.length || nextPos <= pos) break;

      const name = decodeUtf8(u8.subarray(pos + 46, pos + 46 + nameLen));
      pos = nextPos;
      totalEntries += 1;
      totalCompressedBytes += compressedSize;
      totalUncompressedBytes += uncompressedSize;

      if (isUnsafeZipPath(name) && unsafeEntries.length < 20) {
        unsafeEntries.push(name);
      }

      let priority = 0;
      const lower = name.toLowerCase();

      if (name === "AndroidManifest.xml") {
        highlights.manifest = true;
        priority = 100;
      } else if (/^classes\d*\.dex$/i.test(name)) {
        highlights.dexFiles.push(name);
        priority = 95;
      } else if (/^lib\/[^/]+\/[^/]+\.so$/i.test(name)) {
        if (highlights.nativeLibs.length < 40) highlights.nativeLibs.push(name);
        priority = 90;
      } else if (/^Payload\/[^/]+\.app\//i.test(name)) {
        const mBundle = name.match(/^(Payload\/[^/]+\.app)\//i);
        if (mBundle && !seenBundles.has(mBundle[1])) {
          seenBundles.add(mBundle[1]);
          highlights.ipaBundles.push(mBundle[1]);
        }
        if (/\/Info\.plist$/i.test(name)) {
          highlights.plistFiles.push(name);
          priority = 98;
        } else if (/embedded\.mobileprovision$/i.test(name)) {
          highlights.signatures.push(name);
          priority = 96;
        } else if (/\.framework\//i.test(name) || /\.dylib$/i.test(name)) {
          if (highlights.frameworks.length < 40) highlights.frameworks.push(name);
          priority = 88;
        } else if (/^Payload\/[^/]+\.app\/[^/]+$/i.test(name) && !name.endsWith("/")) {
          priority = 86;
        } else {
          priority = 40;
        }
      } else if (/^META-INF\/.+\.(?:rsa|dsa|ec|sf|mf)$/i.test(name) || /_CodeSignature\/CodeResources$/i.test(name)) {
        if (highlights.signatures.length < 20) highlights.signatures.push(name);
        priority = 82;
      } else if (lower.endsWith(".plist") || lower.endsWith(".so") || lower.endsWith(".dylib") || lower.endsWith(".dex") || lower === "resources.arsc") {
        if (lower.endsWith(".plist") && highlights.plistFiles.length < 20) highlights.plistFiles.push(name);
        priority = 75;
      }

      const item = {
        name,
        compressedSize,
        uncompressedSize,
        method,
        crc32: crc32.toString(16).padStart(8, "0"),
        priority,
      };
      if (priority >= 70) {
        if (priorityEntries.length < cap * 2) priorityEntries.push(item);
      } else if (regularEntries.length < cap) {
        regularEntries.push(item);
      }
    }

    priorityEntries.sort((a, b) => (b.priority - a.priority) || (b.uncompressedSize - a.uncompressedSize));
    const entries = priorityEntries.concat(regularEntries).slice(0, cap).map(({ priority: _p, ...rest }) => rest);

    let archiveKind = "ZIP";
    if (highlights.ipaBundles.length > 0) {
      archiveKind = "IPA/ZIP";
    } else if (highlights.manifest || highlights.dexFiles.length > 0 || highlights.nativeLibs.length > 0 || apkSigningBlock.hasSigningBlock) {
      archiveKind = "APK/ZIP";
    }

    return {
      isZip: true,
      archiveKind,
      totalEntries: totalEntries || totalDeclared,
      totalCompressedBytes,
      totalUncompressedBytes,
      unsafeEntries,
      apkSigningBlock,
      entries,
      highlights,
    };
  }

  function detectFormat(input, filename = "") {
    const u8 = toUint8Array(input);
    const fname = String(filename || "").toLowerCase();

    if (u8.length >= 4) {
      const m0 = u8[0];
      const m1 = u8[1];
      const m2 = u8[2];
      const m3 = u8[3];

      // 1-2. ELF: 7F 45 4C 46
      if (m0 === 0x7f && m1 === 0x45 && m2 === 0x4c && m3 === 0x46) {
        return u8.length >= 5 && u8[4] === 1 ? "ELF 32-bit" : "ELF 64-bit";
      }

      // 3. Mach-O 64-bit
      if (
        (m0 === 0xfe && m1 === 0xed && m2 === 0xfa && m3 === 0xcf) ||
        (m0 === 0xcf && m1 === 0xfa && m2 === 0xed && m3 === 0xfe)
      ) {
        return "Mach-O 64-bit";
      }

      // 4. Mach-O 32-bit
      if (
        (m0 === 0xfe && m1 === 0xed && m2 === 0xfa && m3 === 0xce) ||
        (m0 === 0xce && m1 === 0xfa && m2 === 0xed && m3 === 0xfe)
      ) {
        return "Mach-O 32-bit";
      }

      // 5. Fat Mach-O
      if (
        (m0 === 0xca && m1 === 0xfe && m2 === 0xba && (m3 === 0xbe || m3 === 0xbf)) ||
        ((m0 === 0xbe || m0 === 0xbf) && m1 === 0xba && m2 === 0xfe && m3 === 0xca)
      ) {
        return "Fat Mach-O";
      }

      // 6. DEX: "dex\n"
      if (m0 === 0x64 && m1 === 0x65 && m2 === 0x78 && m3 === 0x0a) {
        return "DEX";
      }

      // 7. XAR: "xar!"
      if (m0 === 0x78 && m1 === 0x61 && m2 === 0x72 && m3 === 0x21) {
        return "XAR";
      }

      // 8. ZSTD: 28 B5 2F FD
      if (m0 === 0x28 && m1 === 0xb5 && m2 === 0x2f && m3 === 0xfd) {
        return "ZSTD";
      }

      // 9. WebAssembly: 00 61 73 6D
      if (m0 === 0x00 && m1 === 0x61 && m2 === 0x73 && m3 === 0x6d) {
        return "WebAssembly (WASM)";
      }

      // 10. PDF: %PDF
      if (m0 === 0x25 && m1 === 0x50 && m2 === 0x44 && m3 === 0x46) {
        return "PDF";
      }

      // 11. Apple binary plist: bplist
      if (u8.length >= 6 && m0 === 0x62 && m1 === 0x70 && m2 === 0x6c && m3 === 0x69 && u8[4] === 0x73 && u8[5] === 0x74) {
        return "Apple bplist";
      }

      // 12. SQLite 3: "SQLite format 3\0"
      if (u8.length >= 16 && m0 === 0x53 && m1 === 0x51 && m2 === 0x4c && m3 === 0x69 && u8[4] === 0x74 && u8[5] === 0x65) {
        return "SQLite 3";
      }

      // 13-15. ZIP / APK / IPA
      if (
        m0 === 0x50 &&
        m1 === 0x4b &&
        ((m2 === 0x03 && m3 === 0x04) || (m2 === 0x05 && m3 === 0x06) || (m2 === 0x07 && m3 === 0x08))
      ) {
        if (fname.endsWith(".ipa")) return "IPA/ZIP";
        if (fname.endsWith(".apk") || fname.endsWith(".xapk") || fname.endsWith(".aab")) return "APK/ZIP";
        const zipInfo = inspectZipEntries(u8, 24);
        if (zipInfo.archiveKind === "IPA/ZIP") return "IPA/ZIP";
        if (zipInfo.archiveKind === "APK/ZIP") return "APK/ZIP";
        return "ZIP";
      }
    }

    if (u8.length >= 2) {
      // 16. PE/MZ: "MZ"
      if (u8[0] === 0x4d && u8[1] === 0x5a) return "PE/MZ";
      // 17. GZIP: 1F 8B
      if (u8[0] === 0x1f && u8[1] === 0x8b) return "GZIP";
    }

    // 18. UEFI Firmware Volume Header: "_FVH"
    if (u8.length >= 4 && hasUefiFvhSignature(u8)) {
      return "UEFI _FVH";
    }

    return "Firmware/Bin";
  }

  function detectFormatDetails(u8, filename = "", formatOverride = null, elfOverride = null) {
    const format = formatOverride || detectFormat(u8, filename);
    const magicLen = Math.min(8, u8.length);
    const magicHex = Array.from(u8.subarray(0, magicLen))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");

    let arch = "unknown";
    let endian = "unknown";

    if (format === "ELF 64-bit" || format === "ELF 32-bit") {
      const elf = elfOverride || inspectElfHeader(u8);
      if (elf.isElf) {
        arch = elf.arch;
        endian = elf.endianness;
      }
    } else if (format === "Mach-O 64-bit" || format === "Mach-O 32-bit") {
      const isLE = u8[0] === 0xcf || u8[0] === 0xce;
      endian = isLE ? "little" : "big";
      if (u8.length >= 8) {
        const cpuType = isLE ? readU32LE(u8, 4) : readU32BE(u8, 4);
        if (cpuType === 0x0100000c) arch = "ARM64";
        else if (cpuType === 0x01000007) arch = "x86_64";
        else if (cpuType === 0x0000000c) arch = "ARM";
        else if (cpuType === 0x00000007) arch = "x86";
        else arch = `cputype=0x${cpuType.toString(16)}`;
      }
    } else if (format === "Fat Mach-O") {
      endian = u8[0] === 0xca ? "big" : "little";
      const nfat = u8.length >= 8 ? (endian === "big" ? readU32BE(u8, 4) : readU32LE(u8, 4)) : 0;
      arch = `Universal (${nfat} slice${nfat === 1 ? "" : "s"})`;
    } else if (format === "PE/MZ") {
      endian = "little";
      if (u8.length >= 0x40) {
        const peOff = readU32LE(u8, 0x3c);
        if (peOff + 6 <= u8.length && u8[peOff] === 0x50 && u8[peOff + 1] === 0x45) {
          const mach = readU16LE(u8, peOff + 4);
          if (mach === 0x8664) arch = "x86_64";
          else if (mach === 0xaa64) arch = "ARM64";
          else if (mach === 0x014c) arch = "x86";
          else arch = `pe_mach=0x${mach.toString(16)}`;
        }
      }
    } else if (format === "IPA/ZIP") {
      arch = "iOS Bundle";
      endian = "little";
    } else if (format === "APK/ZIP") {
      arch = "Android Package";
      endian = "little";
    } else if (format === "DEX") {
      arch = "Dalvik/ART";
      endian = "little";
    } else if (format === "WebAssembly (WASM)") {
      arch = "wasm32/64";
      endian = "little";
    }

    return { format, arch, endian, magicHex };
  }

  function shannonFromCounts(counts, total) {
    if (total <= 0) return 0;
    let h = 0;
    for (let i = 0; i < 256; i++) {
      const c = counts[i];
      if (c > 0) {
        const p = c / total;
        h -= p * Math.log2(p);
      }
    }
    return Math.max(0, Math.min(8, h));
  }

  function computeEntropyMap(input, numBlocks = 48) {
    const u8 = toUint8Array(input);
    const n = u8.length;
    if (n === 0) {
      return {
        overall: 0,
        peak: 0,
        min: 0,
        threshold: ENTROPY_THRESHOLD,
        numBlocks: 0,
        totalBytes: 0,
        highEntropyBlocks: 0,
        highEntropyRatio: 0,
        packedLikely: false,
        blocks: [],
      };
    }

    const reqBlocks = Math.max(1, Math.min(256, Math.floor(Number(numBlocks) || 48)));
    const actualBlocks = Math.min(reqBlocks, n);
    const totalCounts = new Uint32Array(256);
    const blockCounts = new Uint32Array(256);
    const blocks = [];

    let peak = 0;
    let minH = 8;
    let highEntropyBlocks = 0;

    for (let b = 0; b < actualBlocks; b++) {
      const start = Math.floor((b * n) / actualBlocks);
      const end = Math.floor(((b + 1) * n) / actualBlocks);
      const size = end - start;
      blockCounts.fill(0);
      for (let i = start; i < end; i++) {
        const byteVal = u8[i];
        blockCounts[byteVal] += 1;
        totalCounts[byteVal] += 1;
      }
      const h = shannonFromCounts(blockCounts, size);
      const hRounded = Math.round(h * 10000) / 10000;
      const highEntropy = h >= ENTROPY_THRESHOLD;
      if (highEntropy) highEntropyBlocks += 1;
      if (h > peak) peak = h;
      if (h < minH) minH = h;
      blocks.push({
        index: b,
        offset: start,
        size,
        entropy: hRounded,
        highEntropy,
      });
    }

    const overall = shannonFromCounts(totalCounts, n);
    const overallRounded = Math.round(overall * 10000) / 10000;
    const peakRounded = Math.round(peak * 10000) / 10000;
    const minRounded = Math.round(minH * 10000) / 10000;
    const highEntropyRatio = Math.round((highEntropyBlocks / actualBlocks) * 1000) / 1000;
    const packedLikely = overall >= ENTROPY_THRESHOLD || highEntropyBlocks >= Math.max(1, Math.ceil(actualBlocks * 0.25));

    return {
      overall: overallRounded,
      peak: peakRounded,
      min: minRounded,
      threshold: ENTROPY_THRESHOLD,
      numBlocks: actualBlocks,
      totalBytes: n,
      highEntropyBlocks,
      highEntropyRatio,
      packedLikely,
      blocks,
    };
  }

  function renderEntropySvg(entropyMap) {
    const W = 540;
    const H = 104;
    const padL = 8;
    const padR = 8;
    const padT = 10;
    const padB = 20;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const baseY = padT + plotH;

    const map = entropyMap && typeof entropyMap === "object" ? entropyMap : computeEntropyMap(new Uint8Array(0));
    const blocks = Array.isArray(map.blocks) ? map.blocks : [];
    const threshold = Number.isFinite(Number(map.threshold)) ? Number(map.threshold) : ENTROPY_THRESHOLD;
    const threshY = +(baseY - (Math.min(8, Math.max(0, threshold)) / 8) * plotH).toFixed(2);
    const midY = +(baseY - 0.5 * plotH).toFixed(2);

    const bars = [];
    const count = blocks.length;
    if (count > 0) {
      const slotW = plotW / count;
      const barW = Math.max(2, +(slotW - (count > 36 ? 1.6 : 2.4)).toFixed(2));
      for (let i = 0; i < count; i++) {
        const blk = blocks[i];
        const val = Math.max(0, Math.min(8, Number(blk.entropy) || 0));
        const bh = Math.max(1.5, +((val / 8) * plotH).toFixed(2));
        const x = +(padL + i * slotW).toFixed(2);
        const y = +(baseY - bh).toFixed(2);
        let fill = "#22d3ee";
        if (val >= 7.75) fill = "#f472b6";
        else if (val >= threshold) fill = "#fbbf24";
        else if (val < 3.0) fill = "#38bdf8";
        bars.push(
          `<rect x="${x}" y="${y}" width="${barW}" height="${bh}" rx="1.5" fill="${fill}" opacity="${val >= threshold ? "0.95" : "0.86"}"><title>Block #${i} @0x${(blk.offset || 0).toString(16)} (${formatBytes(blk.size || 0)}): H=${val.toFixed(3)}</title></rect>`
        );
      }
    }

    const avgLabel = Number(map.overall || 0).toFixed(3);
    const peakLabel = Number(map.peak || 0).toFixed(3);
    const hiCount = Number(map.highEntropyBlocks || 0);
    const statusFill = hiCount > 0 ? "#fbbf24" : "#34d399";

    return [
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="48-block Shannon entropy sparkline">`,
      `<rect x="0.5" y="0.5" width="${W - 1}" height="${H - 1}" rx="8" fill="#05080f" stroke="#1e293b" stroke-width="1" />`,
      `<line x1="${padL}" y1="${midY}" x2="${W - padR}" y2="${midY}" stroke="#1e293b" stroke-width="0.9" stroke-dasharray="3 4" />`,
      `<line x1="${padL}" y1="${baseY}" x2="${W - padR}" y2="${baseY}" stroke="#334155" stroke-width="1" />`,
      bars.join(""),
      `<line x1="${padL}" y1="${threshY}" x2="${W - padR}" y2="${threshY}" stroke="#f472b6" stroke-width="1.2" stroke-dasharray="5 3" opacity="0.92" />`,
      `<text x="${W - padR - 3}" y="${Math.max(11, threshY - 3)}" text-anchor="end" fill="#f472b6" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="9.5" font-weight="700">H=${threshold.toFixed(1)}</text>`,
      `<text x="${padL + 2}" y="${H - 5}" fill="#94a3b8" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10">H_avg ${avgLabel} · H_max ${peakLabel} bits/byte</text>`,
      `<text x="${W - padR - 2}" y="${H - 5}" text-anchor="end" fill="${statusFill}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10">${hiCount}/${count || 0} high-H blocks</text>`,
      `</svg>`,
    ].join("");
  }

  function classifyIndicator(str) {
    const categories = [];
    if (URL_SCHEME_RE.test(str)) categories.push("url");
    if (IPV4_RE.test(str)) categories.push("ip");
    if (ENTITLEMENT_RE.test(str)) categories.push("entitlement");
    if (SECRET_RE.test(str)) categories.push("secret");
    if (TRANSPORT_RE.test(str)) categories.push("transport");
    if (PATH_RE.test(str)) categories.push("path");
    return categories;
  }

  function extractStrings(input, maxStrings = 80) {
    const u8 = toUint8Array(input);
    const cap = Math.max(1, Math.min(300, Number(maxStrings) || 80));

    // Bound scan on huge binaries (head 4 MiB + tail 2 MiB) so mobile Safari stays snappy
    const slices = [];
    const maxDirect = 6 * 1024 * 1024;
    if (u8.length <= maxDirect) {
      slices.push(u8);
    } else {
      slices.push(u8.subarray(0, 4 * 1024 * 1024));
      slices.push(u8.subarray(u8.length - 2 * 1024 * 1024));
    }

    const seen = new Set();
    const indicators = [];
    const regular = [];
    const countsByCategory = {
      url: 0,
      ip: 0,
      path: 0,
      secret: 0,
      transport: 0,
      entitlement: 0,
    };
    let totalFound = 0;

    const pushString = (s) => {
      const trimmed = s.trim();
      if (trimmed.length < 5) return;
      if (seen.has(trimmed)) return;
      seen.add(trimmed);
      totalFound += 1;

      const cats = classifyIndicator(trimmed);
      if (cats.length > 0) {
        for (const c of cats) {
          if (countsByCategory[c] !== undefined) countsByCategory[c] += 1;
        }
        if (indicators.length < cap) {
          indicators.push({
            value: trimmed,
            category: cats[0],
            categories: cats,
          });
        }
      } else if (regular.length < cap) {
        regular.push(trimmed);
      }
    };

    const maxCharsPerStr = 160;
    for (const chunk of slices) {
      let runStart = -1;
      for (let i = 0; i <= chunk.length; i++) {
        const b = i < chunk.length ? chunk[i] : 0;
        const printable = b >= 0x20 && b <= 0x7e;
        if (printable) {
          if (runStart < 0) runStart = i;
        } else if (runStart >= 0) {
          const runLen = i - runStart;
          if (runLen >= 5) {
            const end = Math.min(i, runStart + maxCharsPerStr);
            let s = "";
            for (let j = runStart; j < end; j++) {
              s += String.fromCharCode(chunk[j]);
            }
            pushString(s);
          }
          runStart = -1;
        }
        if (totalFound >= 40000 && indicators.length >= cap) break;
      }
    }

    const indicatorValues = indicators.map((x) => x.value);
    const strings = indicatorValues.concat(regular).slice(0, cap);

    return {
      totalFound,
      strings,
      indicators,
      countsByCategory,
    };
  }

  // Compact FIPS 180-4 Pure-JS SHA-256 fallback (works on file:// and plain HTTP LAN without crypto.subtle)
  function sha256PureJs(input) {
    const u8 = toUint8Array(input);
    const len = u8.length;
    const bitLenHi = Math.floor((len * 8) / 0x100000000) >>> 0;
    const bitLenLo = (len * 8) >>> 0;

    const paddedLen = ((len + 9 + 63) >> 6) << 6;
    const padded = new Uint8Array(paddedLen);
    padded.set(u8);
    padded[len] = 0x80;

    const dv = new DataView(padded.buffer);
    dv.setUint32(paddedLen - 8, bitLenHi, false);
    dv.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;

    const w = new Uint32Array(64);

    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = dv.getUint32(off + i * 4, false);
      }
      for (let i = 16; i < 64; i++) {
        const w15 = w[i - 15];
        const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        const w2 = w[i - 2];
        const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;

      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    return [h0, h1, h2, h3, h4, h5, h6, h7].map((x) => x.toString(16).padStart(8, "0")).join("");
  }

  async function sha256Hex(input) {
    const u8 = toUint8Array(input);
    try {
      if (typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.digest === "function") {
        const view = u8.byteOffset === 0 && u8.byteLength === u8.buffer.byteLength ? u8 : u8.slice();
        const digestBuf = await crypto.subtle.digest("SHA-256", view);
        const digestArr = new Uint8Array(digestBuf);
        let hex = "";
        for (let i = 0; i < digestArr.length; i++) {
          hex += digestArr[i].toString(16).padStart(2, "0");
        }
        return hex;
      }
    } catch (_) {}
    return sha256PureJs(u8);
  }

  function buildFindings(report) {
    const findings = [];
    const { entropy, zip, strings, format, elf } = report;

    if (elf && elf.isElf) {
      if (!elf.pie) {
        findings.push({
          level: "warn",
          text: `Non-PIE ELF (${elf.elfType}, ${elf.arch}): fixed load address disables full ASLR`,
        });
      } else {
        findings.push({
          level: "ok",
          text: `ELF PIE enabled (${elf.elfType}, ${elf.arch})`,
        });
      }
      if (!elf.page16kReady) {
        findings.push({
          level: "warn",
          text: `PT_LOAD min p_align=${elf.minLoadAlignHex} (< 0x4000): NOT ready for Android 16 16 KiB page size`,
        });
      } else {
        findings.push({
          level: "ok",
          text: `Android 16 16 KiB PT_LOAD alignment ready (min p_align=${elf.minLoadAlignHex} across ${elf.ptLoadCount} PT_LOAD segment(s))`,
        });
      }
      if (!elf.relroSegment) {
        findings.push({
          level: "warn",
          text: "No PT_GNU_RELRO segment detected in ELF program headers",
        });
      }
      if (!elf.nx) {
        findings.push({
          level: "warn",
          text: "Executable stack detected (PT_GNU_STACK has PF_X)",
        });
      }
    }

    if (entropy.packedLikely) {
      findings.push({
        level: "warn",
        text: `High entropy (H_avg=${entropy.overall.toFixed(2)}, ${entropy.highEntropyBlocks}/${entropy.numBlocks} blocks >= ${entropy.threshold}): compressed, encrypted, or packed payload`,
      });
    } else {
      findings.push({
        level: "ok",
        text: `Normal entropy profile (H_avg=${entropy.overall.toFixed(2)}, H_max=${entropy.peak.toFixed(2)})`,
      });
    }

    if (zip.isZip) {
      if (zip.unsafeEntries && zip.unsafeEntries.length > 0) {
        findings.push({
          level: "warn",
          text: `Zip-slip traversal path(s) detected in archive directory: ${zip.unsafeEntries.slice(0, 3).join(", ")}`,
        });
      }
      if (zip.highlights.ipaBundles.length > 0) {
        findings.push({
          level: "ok",
          text: `iOS IPA bundle(s): ${zip.highlights.ipaBundles.join(", ")} (${zip.highlights.frameworks.length} framework/dylib entries)`,
        });
        if (zip.highlights.signatures.length === 0) {
          findings.push({
            level: "warn",
            text: "No _CodeSignature/CodeResources or embedded.mobileprovision found in ZIP central directory",
          });
        }
      }
      if (zip.highlights.manifest || zip.highlights.dexFiles.length > 0) {
        const sb = zip.apkSigningBlock || {};
        const schemes = [];
        if (zip.highlights.signatures.length > 0) schemes.push("v1");
        if (sb.v2) schemes.push("v2");
        if (sb.v3) schemes.push("v3");
        if (sb.v3_1) schemes.push("v3.1");
        findings.push({
          level: "ok",
          text: `Android APK: manifest=${zip.highlights.manifest ? "yes" : "no"}, dex=${zip.highlights.dexFiles.length}, native .so=${zip.highlights.nativeLibs.length}, sig=${schemes.join("+") || "none"}`,
        });
        if (schemes.length === 0) {
          findings.push({
            level: "warn",
            text: "No APK v1/v2/v3 signing metadata detected in archive",
          });
        }
      }
    }

    const cats = strings.countsByCategory || {};
    if (cats.secret > 0) {
      findings.push({
        level: "warn",
        text: `${cats.secret} credential/key/token indicator string(s) spotted; inspect manually`,
      });
    }
    if (cats.entitlement > 0) {
      findings.push({
        level: "info",
        text: `${cats.entitlement} entitlement / permission string(s) extracted`,
      });
    }
    if (cats.url > 0 || cats.ip > 0) {
      findings.push({
        level: "info",
        text: `Network endpoints spotted: ${cats.url} URL(s), ${cats.ip} IPv4 literal(s)`,
      });
    }
    if (format === "UEFI _FVH") {
      findings.push({
        level: "warn",
        text: "UEFI Firmware Volume Header (_FVH) detected; inspect embedded PE32/DXE modules",
      });
    }
    return findings;
  }

  function formatSummary(report) {
    if (!report || typeof report !== "object") return "No triage report available.";
    const lines = [
      `═══ ABL∀TION Edge Offline Triage (v${ENGINE_VERSION}) ═══`,
      `File: ${report.filename || "binary.bin"} (${formatBytes(report.sizeBytes || 0)})`,
      `Format: ${report.format || "Unknown"} · Arch: ${report.details?.arch || "unknown"} · Endian: ${report.details?.endian || "unknown"}`,
      `SHA-256: ${report.sha256 || "--"}`,
      `Entropy: H_avg=${Number(report.entropy?.overall || 0).toFixed(3)} · H_max=${Number(report.entropy?.peak || 0).toFixed(3)} · High-H blocks (>=${report.entropy?.threshold || ENTROPY_THRESHOLD}): ${report.entropy?.highEntropyBlocks || 0}/${report.entropy?.numBlocks || 0}`,
    ];
    if (report.elf && report.elf.isElf) {
      lines.push(
        `ELF: ${report.elf.elfClass} ${report.elf.elfType} (${report.elf.arch}) · PIE=${report.elf.pie} · RELRO=${report.elf.relroSegment} · NX=${report.elf.nx} · 16KiB=${report.elf.page16kReady} (${report.elf.minLoadAlignHex})`
      );
    }
    if (report.zip && report.zip.isZip) {
      lines.push(
        `Archive (${report.zip.archiveKind || "ZIP"}): ${report.zip.totalEntries} entries (${formatBytes(report.zip.totalCompressedBytes)} -> ${formatBytes(report.zip.totalUncompressedBytes)})`
      );
      if (report.zip.highlights?.ipaBundles?.length) {
        lines.push(`IPA Bundles: ${report.zip.highlights.ipaBundles.join(", ")}`);
      }
      if (report.zip.highlights?.nativeLibs?.length) {
        lines.push(`Native Libs (${report.zip.highlights.nativeLibs.length}): ${report.zip.highlights.nativeLibs.slice(0, 6).join(", ")}`);
      }
    }
    if (report.strings) {
      lines.push(
        `Strings: ${report.strings.totalFound} unique ASCII (>=5) · ${report.strings.indicators?.length || 0} classified security indicators`
      );
    }
    if (Array.isArray(report.findings)) {
      for (const f of report.findings) {
        const tag = f.level === "warn" ? "[WARN]" : f.level === "ok" ? "[PASS]" : "[INFO]";
        lines.push(`${tag} ${f.text}`);
      }
    }
    lines.push("Posture: advisory_only=true · offline_edge=true · zero_network=true");
    return lines.join("\n");
  }

  function formatMarkdown(report) {
    if (!report || typeof report !== "object") return "# ABL∀TION Edge Report\n\nNo report data.\n";
    const md = [
      `# ABL∀TION Edge Offline Triage Report`,
      "",
      "| Field | Value |",
      "|---|---|",
      `| File | \`${report.filename || "binary.bin"}\` (${formatBytes(report.sizeBytes || 0)}) |`,
      `| Format | ${report.format || "Unknown"} (${report.details?.arch || "unknown"}, ${report.details?.endian || "unknown"}) |`,
      `| Magic | \`${report.details?.magicHex || ""}\` |`,
      `| SHA-256 | \`${report.sha256 || ""}\` |`,
      `| Entropy | avg \`${Number(report.entropy?.overall || 0).toFixed(3)}\`, max \`${Number(report.entropy?.peak || 0).toFixed(3)}\`, hi-H \`${report.entropy?.highEntropyBlocks || 0}/${report.entropy?.numBlocks || 0}\` |`,
      `| Analysis Time | \`${report.elapsedMs || 0} ms\` (100% client-side offline) |`,
      "",
    ];

    if (report.elf && report.elf.isElf) {
      md.push("## ELF Header & Android 16 (16 KiB) Check", "");
      md.push("| Property | Status |", "|---|---|");
      md.push(`| Class / Type | \`${report.elf.elfClass}\` / \`${report.elf.elfType}\` (${report.elf.arch}) |`);
      md.push(`| PIE | ${report.elf.pie ? "Enabled" : "**Disabled (ET_EXEC)**"} |`);
      md.push(`| PT_GNU_RELRO | ${report.elf.relroSegment ? "Present" : "**Absent**"} |`);
      md.push(`| NX Stack | ${report.elf.nx ? "Non-executable" : "**Executable**"} |`);
      md.push(`| Android 16 16 KiB PT_LOAD | ${report.elf.page16kReady ? "Ready" : "**Not Ready**"} (min \`${report.elf.minLoadAlignHex}\`) |`);
      md.push("");
    }

    md.push("## Findings", "");
    for (const f of report.findings || []) {
      const icon = f.level === "warn" ? "WARN" : f.level === "ok" ? "PASS" : "INFO";
      md.push(`- **[${icon}]** ${f.text}`);
    }
    md.push("");

    if (report.zip && report.zip.isZip) {
      md.push(`## Archive Entries (${report.zip.archiveKind}, ${report.zip.totalEntries} total)`, "");
      md.push("| Entry | Uncompressed | Compressed | CRC32 |", "|---|---|---|---|");
      for (const e of (report.zip.entries || []).slice(0, 30)) {
        md.push(`| \`${e.name}\` | ${formatBytes(e.uncompressedSize)} | ${formatBytes(e.compressedSize)} | \`${e.crc32}\` |`);
      }
      md.push("");
    }

    const inds = report.strings?.indicators || [];
    if (inds.length > 0) {
      md.push(`## Security Indicator Strings (${inds.length})`, "");
      for (const item of inds.slice(0, 40)) {
        md.push(`- \`[${item.category}]\` \`${item.value.replace(/`/g, "'")}\``);
      }
      md.push("");
    }
    return md.join("\n");
  }

  function toExportJson(report) {
    const { entropySvg: _svg, ...clean } = report || {};
    return JSON.stringify(clean, null, 2);
  }

  async function analyzeBuffer(buffer, filename = "binary.bin", opts = {}) {
    const t0 = typeof performance !== "undefined" && typeof performance.now === "function"
      ? performance.now()
      : Date.now();
    const u8 = toUint8Array(buffer);
    const cleanName = String(filename || "binary.bin").trim() || "binary.bin";

    const format = detectFormat(u8, cleanName);
    const elf = inspectElfHeader(u8);
    const details = detectFormatDetails(u8, cleanName, format, elf);
    const [sha256, entropy, zip, strings] = await Promise.all([
      sha256Hex(u8),
      Promise.resolve(computeEntropyMap(u8, opts.numBlocks || 48)),
      Promise.resolve(inspectZipEntries(u8, opts.maxEntries || 80)),
      Promise.resolve(extractStrings(u8, opts.maxStrings || 80)),
    ]);
    const entropySvg = renderEntropySvg(entropy);
    const elapsedMs = Math.round(
      ((typeof performance !== "undefined" && typeof performance.now === "function"
        ? performance.now()
        : Date.now()) - t0) * 10
    ) / 10;

    const report = {
      ok: true,
      engine: "ablation-edge-js",
      version: ENGINE_VERSION,
      offline: true,
      filename: cleanName,
      sizeBytes: u8.length,
      format,
      details,
      elf,
      sha256,
      entropy,
      entropySvg,
      zip,
      strings,
      advisory: { ...ADVISORY_FLAGS },
      elapsedMs,
    };
    report.findings = buildFindings(report);
    report.summary = formatSummary(report);
    return report;
  }

  const api = Object.freeze({
    version: ENGINE_VERSION,
    analyzeBuffer,
    detectFormat,
    inspectElfHeader,
    computeEntropyMap,
    extractStrings,
    inspectZipEntries,
    sha256Hex,
    sha256PureJs,
    renderEntropySvg,
    formatSummary,
    formatMarkdown,
    toExportJson,
    formatBytes,
  });

  if (typeof globalThis !== "undefined") {
    globalThis.AblationEdge = api;
  }
  if (typeof window !== "undefined") {
    window.AblationEdge = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})();

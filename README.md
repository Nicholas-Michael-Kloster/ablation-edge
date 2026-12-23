# `ablation-edge`

[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20vanilla%20JS-brightgreen.svg)](src/ablation_edge.js)
[![100% Offline](https://img.shields.io/badge/network-0%20bytes%20uploaded-cyan.svg)](SECURITY.md)
[![Single-File HTML](https://img.shields.io/badge/portable-dist%2Fablation--edge.html-purple.svg)](dist/ablation-edge.html)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Zero-Server, 100% Offline Mobile & Browser Binary / APK / IPA Triage PWA (Single-File Ready).**

`ablation-edge` brings instant static binary inspection directly to **iPhone Safari, iPad Safari, Android Chrome, and air-gapped laptops**, with **zero npm, zero `node_modules`, zero external CDNs, and zero bytes ever leaving your device**.

---

## Features

- **14+ Magic-Header Format Detection**: `ELF 64-bit`, `ELF 32-bit`, `Mach-O 64-bit`, `Mach-O 32-bit`, `Fat Mach-O`, `PE/MZ`, `APK/ZIP`, `IPA/ZIP`, `ZIP`, `DEX`, `XAR`, `ZSTD`, `GZIP`, `UEFI _FVH`, `WebAssembly (WASM)`, `SQLite 3`, `PDF`, `Apple bplist`, and raw firmware (`Firmware/Bin`).
- **In-Browser ELF64/32 Hardening & Android 16 `16 KiB` Check**: Directly parses ELF headers and `PT_LOAD` / `PT_GNU_RELRO` / `PT_GNU_STACK` / `PT_INTERP` / `PT_GNU_PROPERTY` program headers in pure JS to report **Architecture, PIE (`ET_DYN` vs `ET_EXEC`), RELRO, NX, and Android 16 `16 KiB` (`p_align >= 0x4000`) alignment**.
- **48-Block Shannon Entropy Map + Interactive Inline SVG**: Spots packed, compressed, or encrypted payloads (`H >= 7.2` threshold line, hover tooltips per block).
- **Pure-JS ZIP / APK / IPA Central Directory Inspector**: Lists `AndroidManifest.xml`, `classes*.dex`, `lib/*/*.so`, `Payload/*.app`, `Info.plist`, frameworks/dylibs, code signatures, **APK Signing Block v2/v3 magic (`APK Sig Block 42`)**, and flags **zip-slip (`../`)** entries, all without decompressing or writing to disk.
- **Security Indicator String Scanner**: Bounded mobile-safe ASCII scan categorizing URLs, IPv4 literals, sensitive paths, credential/key hints, transport/ATS/cleartext flags, and iOS/Android permissions & entitlements.
- **WebCrypto + Pure-JS FIPS 180-4 SHA-256 Fallback**: Computes exact SHA-256 digests even over `file://` double-click or plain HTTP LAN where `crypto.subtle` is unavailable.
- **One-Tap Reports**: Export full **JSON** or **Markdown** triage reports locally, or copy a concise text summary.

---

## Two Ways to Run (Zero Install)

### 1. Single-File Portable HTML (Air-Gapped / `file://` Double-Click)

Download or copy [`dist/ablation-edge.html`](dist/ablation-edge.html) and open it directly in any browser on macOS, Linux, Windows, iOS Files, or Android, with no web server required.

Rebuild it deterministically from `src/` using pure Python 3.10+ stdlib:

```bash
python3 scripts/build_single_file.py
python3 scripts/build_single_file.py --check
```

### 2. Offline PWA / GitHub Pages (iPhone & Android "Add to Home Screen")

1. Serve `src/` statically (or publish `src/` via GitHub Pages):
   ```bash
   python3 -m http.server 8080 --directory src
   ```
2. Open in **Safari (iOS/iPadOS)** or **Chrome (Android)** and tap **Add to Home Screen**.
3. The included Service Worker (`src/sw.js`) caches all local assets so the app works **100% offline in Airplane Mode**.

---

## Programmatic JS API (`window.AblationEdge`)

```js
const report = await window.AblationEdge.analyzeBuffer(arrayBuffer, "sample.apk");
console.log(report.format, report.sha256, report.entropy.overall);
console.log(report.elf);      // ELF64/32 PIE, RELRO, NX, 16 KiB PT_LOAD alignment (when ELF)
console.log(report.zip);      // APK/IPA/ZIP entry highlights & signing block check
console.log(window.AblationEdge.formatMarkdown(report));
```

---

## Verification & Zero-Dependency Tests

No Node.js or npm required: tests run via pure Python 3.10+ stdlib (including an embedded ES2022+ JS syntax validator, zero-CDN verifier, manifest validator, and single-file bundle reproducibility check):

```bash
python3 -m unittest discover -s tests -v
```

## Companion Projects

- **[avf-doctor](https://github.com/Nicholas-Michael-Kloster/avf-doctor)**: Zero-dependency Android 16 Linux Terminal (AVF) & 16 KiB ARM64 ELF/APK Hardening Auditor CLI.
- **[ABL∀TION](https://github.com/Nicholas-Michael-Kloster/ablation)**: Full defensive reverse-engineering & mobile security audit suite.

## License

MIT License. Copyright (c) 2026 Nicholas Michael Kloster. See [LICENSE](LICENSE).

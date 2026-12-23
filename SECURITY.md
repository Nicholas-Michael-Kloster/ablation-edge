# Security Policy

## Privacy & Client-Side Architecture

`ablation-edge` is a **100% client-side, zero-server, strictly read-only** binary triage PWA:

- **Zero network exfiltration**: Analyzed files are read locally via the browser `File` / `ArrayBuffer` API and never uploaded anywhere.
- **Zero external CDNs or third-party scripts**: All JavaScript, CSS, and SVG assets are self-contained (no analytics, no remote fonts, no CDN scripts).
- **Safe static inspection**: Archives (`.apk`, `.ipa`, `.zip`) are inspected by parsing the ZIP End of Central Directory and Central Directory headers in memory; entries are never executed or extracted to disk, and zip-slip traversal paths are flagged.
- **Bounded scans**: String extraction and archive inspection apply strict upper bounds so large binaries cannot freeze mobile Safari or Chrome.

## Reporting a Vulnerability

If you discover a security bug (such as an XSS vector when rendering untrusted filenames/strings, a parser hang/DoS on crafted binary inputs, or an accidental external network request), please open a private GitHub Security Advisory on this repository with a minimal synthetic reproducer.

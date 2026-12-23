#!/usr/bin/env python3
"""Pure-Python single-file offline bundler for ABL∀TION Edge.

Inlines src/styles.css, src/ablation_edge.js, and src/icon.svg into a single
self-contained HTML file at dist/ablation-edge.html that works directly over
file:// with zero web server and zero network requests.
"""

from __future__ import annotations

import argparse
import base64
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
DEFAULT_OUT = REPO_ROOT / "dist" / "ablation-edge.html"


def build_bundle_html(src_dir: Path = SRC_DIR) -> str:
    html = (src_dir / "index.html").read_text(encoding="utf-8")
    css = (src_dir / "styles.css").read_text(encoding="utf-8").strip()
    engine_js = (src_dir / "ablation_edge.js").read_text(encoding="utf-8").strip()
    icon_svg = (src_dir / "icon.svg").read_bytes()
    icon_b64 = base64.b64encode(icon_svg).decode("ascii")

    # Inline favicon as data URI
    icon_tag = '<link rel="icon" type="image/svg+xml" href="./icon.svg" />'
    if icon_tag not in html:
        raise ValueError("Expected icon link tag not found in src/index.html")
    html = html.replace(
        icon_tag,
        f'<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,{icon_b64}" />',
        1,
    )

    # Remove external manifest link for standalone single-file portability
    manifest_tag = '  <link rel="manifest" href="./manifest.json" />\n'
    html = html.replace(manifest_tag, "", 1)

    # Inline stylesheet
    css_tag = '<link rel="stylesheet" href="./styles.css" />'
    if css_tag not in html:
        raise ValueError("Expected stylesheet link tag not found in src/index.html")
    html = html.replace(css_tag, f"<style>\n{css}\n  </style>", 1)

    # Inline engine script
    js_tag = '<script src="./ablation_edge.js"></script>'
    if js_tag not in html:
        raise ValueError("Expected engine script tag not found in src/index.html")
    html = html.replace(js_tag, f"<script>\n{engine_js}\n  </script>", 1)

    banner = (
        "<!-- Built deterministically by scripts/build_single_file.py: "
        "100% offline single-file edition (zero server, zero external CDNs) -->\n"
    )
    return banner + html


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build single-file offline dist/ablation-edge.html")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output HTML file path")
    parser.add_argument("--check", action="store_true", help="Verify existing bundle matches src/ byte-for-byte")
    args = parser.parse_args(argv)

    bundled = build_bundle_html(SRC_DIR)

    if args.check:
        if not args.out.is_file():
            print(f"MISSING: {args.out}", file=sys.stderr)
            return 1
        existing = args.out.read_text(encoding="utf-8")
        if existing != bundled:
            print(f"OUT OF DATE: {args.out} differs from src/; re-run scripts/build_single_file.py", file=sys.stderr)
            return 1
        print(f"OK: {args.out} is up to date ({len(bundled.encode('utf-8'))} bytes).")
        return 0

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(bundled, encoding="utf-8")
    print(f"Built {args.out} ({len(bundled.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

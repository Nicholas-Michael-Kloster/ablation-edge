"""Zero-dependency pure-Python unittest suite for ablation-edge."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TESTS_DIR = Path(__file__).resolve().parent
for p in (str(_REPO_ROOT), str(_TESTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from js_validator import validate_js_syntax
from scripts.build_single_file import build_bundle_html, main as build_main

SRC_DIR = _REPO_ROOT / "src"
DIST_HTML = _REPO_ROOT / "dist" / "ablation-edge.html"

# Match http:// or https:// URLs; ONLY http://www.w3.org/2000/svg XML namespace is permitted.
URL_RE = re.compile(r"https?://[^\s\"'<>`\\)]+", re.IGNORECASE)
ALLOWED_URLS = frozenset({"http://www.w3.org/2000/svg"})

SCRIPT_BLOCK_RE = re.compile(r"<script(?:\s[^>]*)?>(.*?)</script>", re.DOTALL | re.IGNORECASE)


def _extract_inline_scripts(html_text: str) -> list[str]:
    blocks: list[str] = []
    for match in SCRIPT_BLOCK_RE.finditer(html_text):
        body = match.group(1).strip()
        if body:
            blocks.append(body)
    return blocks


class TestAblationEdgeRepo(unittest.TestCase):
    def test_js_syntax_valid_across_src_and_dist(self) -> None:
        js_files = [SRC_DIR / "ablation_edge.js", SRC_DIR / "sw.js"]
        for jf in js_files:
            self.assertTrue(jf.is_file(), f"Missing {jf}")
            errors = validate_js_syntax(jf.read_text(encoding="utf-8"), filename=jf.name)
            self.assertEqual(errors, [], f"JS syntax errors in {jf.name}: {errors[:5]}")

        index_html = (SRC_DIR / "index.html").read_text(encoding="utf-8")
        index_scripts = _extract_inline_scripts(index_html)
        self.assertGreaterEqual(len(index_scripts), 1)
        for idx, code in enumerate(index_scripts):
            errors = validate_js_syntax(code, filename=f"src/index.html#script{idx}")
            self.assertEqual(errors, [], f"JS syntax errors in src/index.html#script{idx}: {errors[:5]}")

        self.assertTrue(DIST_HTML.is_file(), "dist/ablation-edge.html must be built")
        dist_html = DIST_HTML.read_text(encoding="utf-8")
        dist_scripts = _extract_inline_scripts(dist_html)
        self.assertGreaterEqual(len(dist_scripts), 2)
        for idx, code in enumerate(dist_scripts):
            errors = validate_js_syntax(code, filename=f"dist/ablation-edge.html#script{idx}")
            self.assertEqual(errors, [], f"JS syntax errors in dist/ablation-edge.html#script{idx}: {errors[:5]}")

    def test_zero_external_cdn_or_network_urls_in_src_and_dist(self) -> None:
        targets = sorted(p for p in SRC_DIR.iterdir() if p.is_file()) + [DIST_HTML]
        for path in targets:
            text = path.read_text(encoding="utf-8")
            found = set(URL_RE.findall(text))
            disallowed = sorted(u for u in found if u not in ALLOWED_URLS)
            self.assertEqual(
                disallowed,
                [],
                f"Disallowed external URL(s) in {path.relative_to(_REPO_ROOT)}: {disallowed}",
            )

    def test_manifest_json_valid_and_complete(self) -> None:
        manifest_path = SRC_DIR / "manifest.json"
        self.assertTrue(manifest_path.is_file())
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        for req in ("name", "short_name", "start_url", "display", "background_color", "theme_color", "icons"):
            self.assertIn(req, data, f"Missing manifest key: {req}")
        self.assertEqual(data["display"], "standalone")
        self.assertGreaterEqual(len(data["icons"]), 1)
        icon_src = data["icons"][0]["src"].lstrip("./")
        self.assertTrue((SRC_DIR / icon_src).is_file(), f"Manifest icon missing: {icon_src}")

    def test_required_engine_apis_elf_16k_svg_and_sha256_present(self) -> None:
        engine = (SRC_DIR / "ablation_edge.js").read_text(encoding="utf-8")
        required_tokens = [
            "function inspectElfHeader(",
            "page16kReady",
            "0x4000",
            "function inspectZipEntries(",
            "function inspectApkSigningBlock(",
            "function computeEntropyMap(",
            "function renderEntropySvg(",
            "http://www.w3.org/2000/svg",
            "function extractStrings(",
            "function sha256PureJs(",
            "function sha256Hex(",
            "crypto.subtle.digest",
            "function formatSummary(",
            "function formatMarkdown(",
            "function toExportJson(",
            "async function analyzeBuffer(",
            "AblationEdge",
        ]
        for tok in required_tokens:
            self.assertIn(tok, engine, f"Missing expected engine capability: {tok}")

    def test_html_accessibility_and_zero_script_src_in_dist(self) -> None:
        index_html = (SRC_DIR / "index.html").read_text(encoding="utf-8")
        for attr in ('aria-label=', 'aria-live="polite"', 'role="button"', 'id="dlJsonBtn"', 'id="dlMdBtn"'):
            self.assertIn(attr, index_html)

        dist_html = DIST_HTML.read_text(encoding="utf-8")
        self.assertNotIn('<script src="', dist_html)
        self.assertNotIn('<link rel="stylesheet"', dist_html)
        self.assertIn("data:image/svg+xml;base64,", dist_html)
        self.assertIn("function sha256PureJs(", dist_html)
        self.assertIn("function inspectElfHeader(", dist_html)

    def test_build_single_file_reproducible_and_check_passes(self) -> None:
        rc = build_main(["--check"])
        self.assertEqual(rc, 0)

        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "rebuilt.html"
            rc2 = build_main(["--out", str(out_file)])
            self.assertEqual(rc2, 0)
            self.assertEqual(
                out_file.read_text(encoding="utf-8"),
                DIST_HTML.read_text(encoding="utf-8"),
                "Single-file bundle is not deterministic/reproducible",
            )
            self.assertEqual(build_bundle_html(SRC_DIR), DIST_HTML.read_text(encoding="utf-8"))

    def test_no_personal_home_paths_leaked(self) -> None:
        for path in _REPO_ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.name == "test_ablation_edge_repo.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn("/home/" + "droid", text, f"Personal path leaked in {path}")


if __name__ == "__main__":
    unittest.main()

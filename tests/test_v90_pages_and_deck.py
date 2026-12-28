#!/usr/bin/env python3
"""
Offline stdlib verification suite for VeriSubnet v9.0.0 Strict-CSP Pages Workbench,
2x 300-DPI Figures, 10-Slide Pure-Vector Pitch Deck, and Flagship README.md.
"""
from __future__ import annotations

import ast
import hashlib
import json
import pathlib
import re
import struct
import unittest
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIVE_CORE_COMMIT = "3605b781a439648a69964f5b61c188757aec56f0"
FIG1_NAME = "fig1_verisubnet_v90_200rule_ast_taint_300dpi.png"
FIG2_NAME = "fig2_verisubnet_v90_finney_1282f_u16_drift_300dpi.png"
DECK_NAME = "verisubnet_v90_bittensor_hackathon_deck.pdf"

EXPECTED_TRACKED = sorted([
    "README.md",
    f"deck/{DECK_NAME}",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/verisubnet_v90_portal_data.json",
    f"docs/deck/{DECK_NAME}",
    "docs/favicon.svg",
    "docs/index.html",
    f"docs/media/{FIG1_NAME}",
    f"docs/media/{FIG2_NAME}",
    "docs/styles.css",
    f"media/{FIG1_NAME}",
    f"media/{FIG2_NAME}",
    "tests/test_v90_pages_and_deck.py",
])


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_pdf_stream_text(pdf_bytes: bytes) -> str:
    chunks = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.DOTALL):
        raw = m.group(1)
        try:
            dec = zlib.decompress(raw)
        except Exception:
            dec = raw
        if b"BT\n" in dec or b"\nET\n" in dec or b" Tj" in dec or b" TJ" in dec:
            chunks.append(dec.decode("latin1", errors="ignore"))
    return "\n".join(chunks)


def read_png_info(path: pathlib.Path):
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"Invalid PNG signature in {path.name}")
    pos = 8
    w = h = 0
    dpi_x = dpi_y = 0.0
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos+4])[0]
        ctype = data[pos+4:pos+8]
        cdata = data[pos+8:pos+8+length]
        pos += 12 + length
        if ctype == b"IHDR":
            w, h = struct.unpack(">II", cdata[:8])
        elif ctype == b"pHYs" and length == 9:
            px, py, unit = struct.unpack(">IIB", cdata)
            if unit == 1:
                dpi_x = px * 0.0254
                dpi_y = py * 0.0254
    return w, h, dpi_x, dpi_y


class TestVeriSubnetV90PagesAndDeck(unittest.TestCase):
    def test_01_strict_csp_and_zero_inline_or_external_assets(self):
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        headers = (ROOT / "docs" / "_headers").read_text(encoding="utf-8")
        js = (ROOT / "docs" / "app.js").read_text(encoding="utf-8")
        self.assertIn("default-src 'self'", html)
        self.assertIn("script-src 'self'", html)
        self.assertIn("style-src 'self'", html)
        self.assertIn("default-src 'self'", headers)
        self.assertIn(f'href="deck/{DECK_NAME}"', html)
        self.assertNotIn("../deck/", html)
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)")
        self.assertNotRegex(html, r"<style\b")
        self.assertNotRegex(html, r"\son[a-z]+\s*=")
        self.assertNotRegex(html, r"\sstyle\s*=")
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("outerHTML", js)
        self.assertNotIn("document.write", js)
        self.assertNotIn("https://cdn", html)
        self.assertNotIn("fonts.googleapis.com", html)

    def test_02_portal_json_exact_v90_core_parity_and_200_catalog(self):
        data = json.loads((ROOT / "docs" / "data" / "verisubnet_v90_portal_data.json").read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "9.0.0")
        self.assertEqual(data["live_core_commit"], LIVE_CORE_COMMIT)
        k = data["kpis"]
        self.assertEqual(k["rules_total"], 200)
        self.assertEqual(k["rules_v90_new"], 25)
        self.assertEqual(k["finney_findings_total"], 1282)
        self.assertEqual(k["finney_v90_new"], 250)
        self.assertEqual(k["finney_critical"], 914)
        self.assertEqual(k["finney_high"], 352)
        self.assertEqual(k["finney_moderate"], 16)
        self.assertEqual(k["finney_low"], 0)
        self.assertEqual(k["finney_sn61_v90_findings"], 0)
        self.assertEqual(k["provenance_bits"], 6)
        self.assertEqual(k["provenance_mask_hex"], "0x3f")
        self.assertEqual(k["ast_hazards_count"], 8)
        self.assertEqual(k["attacks_blocked"], 1600)
        self.assertEqual(k["compliant_fp"], 0)
        self.assertEqual(k["guarded_exposure_rao"], 0)
        self.assertEqual(k["accounting_drift_rao"], 0)
        self.assertEqual(k["peak_u16_drift_subnet"], "SN21")
        self.assertEqual(k["peak_u16_drift_ulp"], 26)
        self.assertEqual(k["cumulative_unit_tests"], 334)
        self.assertEqual(k["synthetic_tokens"], 0)
        self.assertEqual(len(data["provenance_bits"]), 6)
        self.assertEqual([b["hex"] for b in data["provenance_bits"]], ["0x01", "0x02", "0x04", "0x08", "0x10", "0x20"])
        self.assertEqual(len(data["ast_hazards"]), 8)
        self.assertEqual(len(data["domains"]), 5)
        self.assertEqual(sum(d["finney_findings"] for d in data["domains"]), 250)
        self.assertEqual(len(data["flagship_u16_subnets"]), 16)
        self.assertTrue(all(s["exact_norm_drift"] == 0 for s in data["flagship_u16_subnets"]))
        self.assertEqual(len(data["finney_v90_findings"]), 250)
        self.assertEqual(len(data["catalog_200"]), 200)
        self.assertEqual(sum(1 for r in data["catalog_200"] if r["is_v90"]), 25)
        self.assertTrue(all(r["cwe"].startswith("CWE-") for r in data["catalog_200"]))
        self.assertTrue(all(r["severity"] in ("CRITICAL", "HIGH", "MODERATE", "LOW") for r in data["catalog_200"]))

    def test_03_honest_scope_disclosure_preserved(self):
        data = json.loads((ROOT / "docs" / "data" / "verisubnet_v90_portal_data.json").read_text(encoding="utf-8"))
        d = data["honest_scope_disclosure"]
        self.assertEqual(d["scope"], "LOCAL_SIMULATION_BENCHMARK")
        self.assertFalse(d["live_mainnet_tao_claimed"])
        self.assertFalse(d["live_testnet_netuid_registered"])
        self.assertFalse(d["onchain_extrinsics_broadcast"])
        self.assertEqual(d["claimed_zero_days"], 0)
        self.assertEqual(d["fabricated_tx_hashes"], 0)
        self.assertEqual(d["paid_gpu_usd"], 0.0)
        self.assertEqual(d["t0_block_number"], 9800186)
        self.assertEqual(d["t1_block_number"], 9803883)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("LOCAL_SIMULATION_BENCHMARK", readme)
        self.assertIn("live_mainnet_tao_claimed = false", readme)
        self.assertIn(LIVE_CORE_COMMIT, readme)
        # Verify every markdown (#anchor) link in README.md resolves to an actual GitHub heading slug
        slugs = set()
        for m in re.finditer(r"^#{1,6}\s+(.+)$", readme, re.MULTILINE):
            raw_h = m.group(1).strip().lower()
            cleaned = re.sub(r"[^a-z0-9\s-]", "", raw_h)
            slugs.add(re.sub(r"\s+", "-", cleaned.strip()))
        anchors = re.findall(r"\]\(#([a-z0-9-]+)\)", readme)
        self.assertGreaterEqual(len(anchors), 4)
        for anc in anchors:
            self.assertIn(anc, slugs, f"Broken README anchor: #{anc}")

    def test_04_figures_300dpi_and_docs_media_mirror_parity(self):
        for fname in (FIG1_NAME, FIG2_NAME):
            p1 = ROOT / "media" / fname
            p2 = ROOT / "docs" / "media" / fname
            self.assertTrue(p1.is_file() and p2.is_file())
            self.assertEqual(sha256_bytes(p1.read_bytes()), sha256_bytes(p2.read_bytes()))
            w, h, dx, dy = read_png_info(p1)
            self.assertGreaterEqual(w, 3000)
            self.assertGreaterEqual(h, 1800)
            self.assertAlmostEqual(dx, 300.0, delta=2.0)
            self.assertAlmostEqual(dy, 300.0, delta=2.0)

    def test_05_pure_vector_10slide_pdf_structure_and_docs_mirror(self):
        p1 = ROOT / "deck" / DECK_NAME
        p2 = ROOT / "docs" / "deck" / DECK_NAME
        self.assertTrue(p1.is_file() and p2.is_file())
        raw = p1.read_bytes()
        self.assertEqual(sha256_bytes(raw), sha256_bytes(p2.read_bytes()))
        self.assertTrue(raw.startswith(b"%PDF-"))
        self.assertEqual(len(re.findall(rb"/Type\s*/Page\b", raw)), 10)
        self.assertNotIn(b"/Subtype /Image", raw)

    def test_06_canonical_sha256sums_and_allowed_overlay_paths(self):
        sums_path = ROOT / "SHA256SUMS_V90_PAGES.txt"
        lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        seen = []
        for ln in lines:
            h, rel = ln.split("  ", 1)
            seen.append(rel)
            fp = ROOT / rel
            self.assertTrue(fp.is_file(), f"Missing file: {rel}")
            self.assertEqual(sha256_bytes(fp.read_bytes()), h, f"SHA mismatch: {rel}")
        self.assertEqual(seen, EXPECTED_TRACKED)
        self.assertEqual(seen, sorted(seen))

    def test_07_mobile_css_zero_overflow_guardrails(self):
        css = (ROOT / "docs" / "styles.css").read_text(encoding="utf-8")
        self.assertIn("overflow-x: hidden", css)
        self.assertIn("@media (max-width: 600px)", css)
        self.assertIn("overflow-wrap: anywhere", css)
        self.assertRegex(css, r"\.hazard-sum\s*\{[^}]*overflow-wrap:\s*anywhere;[^}]*word-break:\s*break-word;")
        # Ensure this test file contains 0 ast.Assert statements (safe under python3 -O)
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        self.assertEqual(sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert)), 0)

    def test_08_zero_internal_jargon_in_public_assets(self):
        banned = [
            "t1-apex", "t2-live-breakthrough", "t3-judge-v2", "t4-sec-open",
            "t1-prize-critic", "t4-design-ops", "PRIZE_READY", "Live-Bound",
            "#544", "#1226", "RO-Nobody", "bwrap", "VPS_PRE", "VPS_POST",
        ]
        targets = [
            (ROOT / "README.md").read_text(encoding="utf-8"),
            (ROOT / "docs" / "index.html").read_text(encoding="utf-8"),
            (ROOT / "docs" / "app.js").read_text(encoding="utf-8"),
            (ROOT / "docs" / "data" / "verisubnet_v90_portal_data.json").read_text(encoding="utf-8"),
            extract_pdf_stream_text((ROOT / "deck" / DECK_NAME).read_bytes()),
        ]
        for txt in targets:
            for tok in banned:
                self.assertNotIn(tok, txt, f"Forbidden internal token found: {tok}")


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Offline stdlib test suite for VeriSubnet v8.0.0 Pages Workbench, 300-DPI Figures & 10-Slide Pure-Vector Deck."""
import hashlib
import json
import re
import struct
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE_CORE_COMMIT = "6b9d2f47a0c7cffda3d2bbcd0010e4b124954a1e"
FIG1_NAME = "fig1_verisubnet_v80_175rule_ast_hazards_300dpi.png"
FIG2_NAME = "fig2_verisubnet_v80_finney_q64_ulp_1032f_300dpi.png"

EXPECTED_AST_HAZARDS = [
    "bare_except_or_swallowed_extrinsic",
    "float_clmm_or_sqrt_price_math",
    "hardcoded_secret_or_mnemonic",
    "non_csprng_commit_random",
    "pickle_or_eval_synapse_deser",
    "shell_injection_btcli",
    "unbounded_async_gather_without_semaphore",
    "unverified_tls_or_ws_subtensor",
]

FORBIDDEN_INTERNAL_TOKENS = [
    "t3-judge-v2",
    "t4-sec-open",
    "t1-prize-critic",
    "PRIZE_READY",
    "Live-Bound",
    "LIVE-BOUND",
    "#537",
    "#12123",
    "#12125",
    "#12130",
    "bwrap",
    "BWRAP",
    "RO-Nobody",
    "RO-NOBODY",
    "VPS_PRE",
    "VPS_POST",
]


def png_dimensions_and_dpi(path: Path):
    raw = path.read_bytes()
    if raw[:8] != b"\x89PNG\r\n\x1a\n":
        raise AssertionError(f"Not a valid PNG: {path}")
    w, h = struct.unpack(">II", raw[16:24])
    dpi_x = dpi_y = None
    pos = 8
    while pos < len(raw):
        length = struct.unpack(">I", raw[pos:pos+4])[0]
        ctype = raw[pos+4:pos+8]
        chunk = raw[pos+8:pos+8+length]
        if ctype == b"pHYs" and length == 9:
            px_m, py_m, unit = struct.unpack(">IIB", chunk)
            if unit == 1:
                dpi_x = round(px_m / 39.37007874)
                dpi_y = round(py_m / 39.37007874)
        pos += 12 + length
    return w, h, dpi_x, dpi_y


def extract_pdf_stream_text(pdf_path: Path) -> str:
    raw = pdf_path.read_bytes()
    chunks = [raw.decode("latin1", errors="ignore")]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.S):
        try:
            chunks.append(zlib.decompress(m.group(1)).decode("latin1", errors="ignore"))
        except Exception:
            pass
    return "\n".join(chunks)


class TestVeriSubnetV80PagesAndDeck(unittest.TestCase):
    def test_01_strict_csp_and_zero_inline_or_external_assets(self):
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        headers = (ROOT / "docs" / "_headers").read_text(encoding="utf-8")
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("script-src 'self'", html)
        self.assertIn("style-src 'self'", html)
        self.assertIn("Content-Security-Policy: default-src 'self'", headers)
        self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.I))
        self.assertIsNone(re.search(r"\sstyle\s*=", html, re.I))
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", html, re.I))
        self.assertNotIn("googleapis.com", html)
        self.assertNotIn("cdnjs.cloudflare.com", html)
        self.assertNotIn("unpkg.com", html)
        self.assertNotIn("jsdelivr.net", html)

    def test_02_portal_json_exact_v80_core_parity_and_ast_mapping(self):
        data = json.loads((ROOT / "docs" / "data" / "verisubnet_v80_portal_data.json").read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "8.0.0")
        self.assertEqual(data["live_core_commit"], LIVE_CORE_COMMIT)
        self.assertEqual(data["deterministic_core_sha256"], "80738e5f5caa1d2ca3989f96dca6d212d34380f80269a175c90b4989b0621b9a")
        k = data["kpis"]
        self.assertEqual(k["rules_total"], 175)
        self.assertEqual(k["rules_prior"], 150)
        self.assertEqual(k["rules_v80_new"], 25)
        self.assertEqual(k["finney_cumulative_findings"], 1032)
        self.assertEqual(k["finney_v80_findings"], 203)
        self.assertEqual(k["finney_v80_critical"], 155)
        self.assertEqual(k["finney_v80_high"], 48)
        self.assertEqual(k["finney_sn61_v80_findings"], 0)
        self.assertEqual(k["cumulative_severity"], {"CRITICAL": 745, "HIGH": 271, "MODERATE": 16, "LOW": 0})
        self.assertEqual(k["ast_hazard_detectors"], 8)
        self.assertEqual(k["peak_q64_subnet"], "SN8")
        self.assertEqual(k["peak_q64_ulps"], 257)
        self.assertEqual(k["patch_before"], 25)
        self.assertEqual(k["patch_after"], 0)
        self.assertEqual(k["sarif_diff_exit_codes"], [0, 1, 0])
        self.assertEqual(len(data["rules_catalog"]), 175)
        self.assertEqual(len(data["finney_v80_findings"]), 203)
        self.assertEqual(len(data["q64_ulp_drift"]), 16)
        self.assertEqual(sorted(h["id"] for h in data["ast_hazards"]), EXPECTED_AST_HAZARDS)

        # Verify programmatic 1:1 AST-hazard rule mapping & Finney count parity against rules_catalog
        v80_rules = [r for r in data["rules_catalog"] if r["version"] == "v8.0"]
        self.assertEqual(len(v80_rules), 25)
        for h in data["ast_hazards"]:
            expected_rules = [r["id"] for r in v80_rules if h["id"] in r["ast_hazards"]]
            expected_finney = sum(r["finney_count"] for r in v80_rules if h["id"] in r["ast_hazards"])
            self.assertEqual(h["rules"], expected_rules, f"AST hazard rule mismatch for {h['id']}")
            self.assertEqual(h["rule_count"], len(expected_rules))
            self.assertEqual(h["finney_findings"], expected_finney, f"AST hazard Finney mismatch for {h['id']}")

    def test_03_honest_scope_disclosure_preserved(self):
        data = json.loads((ROOT / "docs" / "data" / "verisubnet_v80_portal_data.json").read_text(encoding="utf-8"))
        hsd = data["honest_scope_disclosure"]
        self.assertEqual(hsd["scope"], "LOCAL_SIMULATION_BENCHMARK")
        self.assertFalse(hsd["live_mainnet_tao_claimed"])
        self.assertFalse(hsd["onchain_extrinsics_broadcast"])
        self.assertEqual(hsd["claimed_zero_days"], 0)
        self.assertEqual(hsd["fabricated_tx_hashes"], 0)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("LOCAL_SIMULATION_BENCHMARK", readme)
        self.assertIn(LIVE_CORE_COMMIT, readme)

    def test_04_figures_300dpi_and_docs_media_mirror_parity(self):
        for fn in (FIG1_NAME, FIG2_NAME):
            p_m = ROOT / "media" / fn
            p_d = ROOT / "docs" / "media" / fn
            self.assertTrue(p_m.exists(), f"Missing {p_m}")
            self.assertTrue(p_d.exists(), f"Missing {p_d}")
            self.assertEqual(p_m.read_bytes(), p_d.read_bytes(), f"Mirror drift on {fn}")
            w, h, dx, dy = png_dimensions_and_dpi(p_m)
            self.assertEqual((w, h), (3600, 2100))
            self.assertEqual((dx, dy), (300, 300))

    def test_05_pure_vector_10slide_pdf_structure_and_docs_mirror(self):
        pdf_path = ROOT / "deck" / "verisubnet_v80_bittensor_hackathon_deck.pdf"
        docs_pdf = ROOT / "docs" / "deck" / "verisubnet_v80_bittensor_hackathon_deck.pdf"
        self.assertTrue(pdf_path.exists())
        self.assertTrue(docs_pdf.exists())
        raw = pdf_path.read_bytes()
        self.assertEqual(raw, docs_pdf.read_bytes(), "docs/deck PDF mirror must be bit-identical to deck/ PDF")
        self.assertTrue(raw.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", raw[-1024:])
        pages = re.findall(rb"/Type\s*/Page\b(?!s)", raw)
        self.assertEqual(len(pages), 10, f"Expected 10 slides, found {len(pages)}")
        self.assertNotIn(b"/Subtype /Image", raw, "PDF deck must be 100% pure vector (0 raster images)")

    def test_06_canonical_sha256sums_and_zero_core_overlay_paths(self):
        sums_path = ROOT / "SHA256SUMS_V80_PAGES.txt"
        self.assertTrue(sums_path.exists())
        lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 15)
        rels = []
        allowed_prefixes = ("docs/", "deck/", "media/")
        allowed_exact = {"README.md", "tests/test_v80_pages_and_deck.py"}
        for ln in lines:
            digest, rel = ln.split("  ", 1)
            rels.append(rel)
            self.assertTrue(
                rel in allowed_exact or rel.startswith(allowed_prefixes),
                f"Disallowed overlay path (potential Core collision): {rel}",
            )
            fp = ROOT / rel
            self.assertTrue(fp.exists(), f"Missing tracked file: {rel}")
            actual = hashlib.sha256(fp.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch on {rel}")
        self.assertEqual(rels, sorted(rels), "SHA256SUMS_V80_PAGES.txt must be LC_ALL=C sorted")

    def test_07_mobile_css_zero_overflow_guardrails_present(self):
        css = (ROOT / "docs" / "styles.css").read_text(encoding="utf-8")
        self.assertIn("@media (max-width: 760px)", css)
        self.assertIn("minmax(0, 1fr)", css)
        self.assertIn("overflow-wrap: anywhere", css)
        self.assertGreater(css.rfind("@media (max-width: 760px)"), css.rfind(".footer-inner"))

    def test_08_zero_internal_jargon_in_public_assets(self):
        text_files = [
            ROOT / "README.md",
            ROOT / "docs" / "index.html",
            ROOT / "docs" / "app.js",
            ROOT / "docs" / "styles.css",
            ROOT / "docs" / "data" / "verisubnet_v80_portal_data.json",
        ]
        for tf in text_files:
            content = tf.read_text(encoding="utf-8")
            for tok in FORBIDDEN_INTERNAL_TOKENS:
                self.assertNotIn(tok, content, f"Internal token {tok!r} leaked into {tf.name}")
        pdf_txt = extract_pdf_stream_text(ROOT / "deck" / "verisubnet_v80_bittensor_hackathon_deck.pdf")
        for tok in FORBIDDEN_INTERNAL_TOKENS:
            self.assertNotIn(tok, pdf_txt, f"Internal token {tok!r} leaked into PDF deck")


if __name__ == "__main__":
    unittest.main()

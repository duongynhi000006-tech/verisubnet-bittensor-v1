#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.7.0 -- Clean-Room Unit Test Suite for Flagship Pages, 10-Slide Deck PDF,
and 2x 300-DPI Publication Figures.
100% Pure Python 3.10+ stdlib (zero writes to stage tree, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
STAGE_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_v27_pages_data as bmod
import verify_v27_pages_and_deck as vmod


class TestVeriSubnetV27PagesAndDeck(unittest.TestCase):
    def test_01_full_verifier_passes_with_sums_and_zero_jargon(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok, f"Verifier failed: {rep.get('errors')}")
        self.assertEqual(rep["status"], "VERISUBNET_V27_PAGES_AND_DECK_VERIFIED")
        self.assertEqual(rep["stage_files_expected"], 22)
        self.assertEqual(rep["sha256sums_verified_count"], 22)
        self.assertEqual(rep["public_jargon_hits"], 0)
        self.assertEqual(rep["errors"], [])

    def test_02_deck_pdf_10_slides_1440x810pt_and_clickable_uris(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        pdf = rep["pdf"]
        self.assertEqual(pdf["pages"], 10)
        self.assertGreaterEqual(len(pdf["clickable_uris"]), 5)
        self.assertIn(bmod.LIVE_PORTAL_URL, pdf["clickable_uris"])
        self.assertIn(bmod.LIVE_DEMO_VIDEO_URL, pdf["clickable_uris"])
        self.assertIn(bmod.LIVE_REPO_URL, pdf["clickable_uris"])
        gen_src = (SCRIPTS_DIR / "generate_v27_deck_and_figures.py").read_text(encoding="ascii")
        self.assertNotIn("5800", gen_src)
        self.assertNotIn("6100", gen_src)
        self.assertIn("Four Live Bittensor Security", gen_src)
        self.assertIn("reverse_lag_cosine_bps", gen_src)
        self.assertIn("reverse_lag_spearman_bps", gen_src)

    def test_03_both_300dpi_figures_exact_3600x2100_and_mirrored(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        self.assertEqual(len(rep["pngs_300dpi"]), 2)
        for nm, meta in rep["pngs_300dpi"].items():
            self.assertEqual((meta["w"], meta["h"]), (3600, 2100))
            self.assertEqual(meta["phys"], [11811, 11811, 1])
            self.assertEqual(
                bmod.sha256_file(STAGE_ROOT / "media" / nm),
                bmod.sha256_file(STAGE_ROOT / "docs" / "media" / nm),
            )

    def test_04_portal_data_v27_dtao_crv3_and_12rule_53_sarif_integrity(self) -> None:
        dj = json.loads((STAGE_ROOT / "docs" / "data" / "v27_portal_data.json").read_text(encoding="ascii"))
        self.assertEqual(dj["version"], "2.7.0")
        self.assertEqual(dj["dtao_amm"]["finney_audit"]["subnets_audited"], 16)
        self.assertEqual(len(dj["dtao_amm"]["finney_audit"]["findings"]), 12)
        self.assertEqual(dj["crv3_collusion"]["detection_metrics"]["precision_bps"], 10000)
        self.assertEqual(dj["crv3_collusion"]["detection_metrics"]["recall_bps"], 10000)
        self.assertEqual(dj["sarif"]["rule_catalog_count"], 12)
        self.assertEqual(dj["sarif"]["total_findings"], 53)
        self.assertEqual(dj["sarif"]["yuma_findings"], 41)
        self.assertEqual(dj["sarif"]["dtao_findings"], 12)
        self.assertFalse(dj["honest_scope_disclosure"]["live_testnet_netuid_registered"])
        self.assertEqual(dj["honest_scope_disclosure"]["fabricated_tx_hashes"], 0)

    def test_05_strict_csp_html_zero_backticks_and_safe_app_js(self) -> None:
        html_txt = (STAGE_ROOT / "docs" / "index.html").read_text(encoding="ascii")
        self.assertIn("default-src 'self'; script-src 'self'; style-src 'self';", html_txt)
        self.assertNotIn("`", html_txt)
        self.assertIn(bmod.LIVE_DECK_PDF_URL, html_txt)
        self.assertIn(bmod.LIVE_DEMO_VIDEO_URL, html_txt)
        self.assertNotIn("Te8PwqKWC6hzQrYAVTuxb.mp4", html_txt)
        js_txt = (STAGE_ROOT / "docs" / "app.js").read_text(encoding="ascii")
        for sink in ("innerHTML", "outerHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(sink, js_txt)

    def test_06_zero_collision_overlay_and_pure_ascii_lf(self) -> None:
        for forbidden in vmod.FORBIDDEN_OVERLAY_PATHS:
            self.assertFalse((STAGE_ROOT / forbidden).exists(), f"Forbidden collision: {forbidden}")
        for rel in vmod.EXPECTED_STAGE_FILES + ["SHA256SUMS.txt"]:
            if rel.endswith(".png") or rel.endswith(".pdf"):
                continue
            raw = (STAGE_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {rel}")
            self.assertNotIn(b"\x00", raw, f"NUL found in {rel}")
            raw.decode("ascii")

    def test_07_negative_output_guards_fail_closed_rc2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs27p_neg_") as td:
            td_p = Path(td)
            for tok in bmod.FORBIDDEN_OUT_TOKENS:
                bad = td_p / f"out_{tok}.json"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", str(SCRIPTS_DIR / "verify_v27_pages_and_deck.py"), "--out-json", str(bad)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, f"Expected rc=2 for token '{tok}', got {r.returncode}")

            sym = td_p / "sym_out.json"
            os.symlink(str(td_p / "real.json"), str(sym))
            for bad_arg in (str(td_p / ".." / "escape.json"), str(sym), str(STAGE_ROOT / "in_stage.json"), str(td_p)):
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", str(SCRIPTS_DIR / "verify_v27_pages_and_deck.py"), "--out-json", bad_arg],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, f"Expected rc=2 for {bad_arg}, got {r.returncode}")

    def test_08_cli_verifier_writes_safe_external_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs27p_ok_") as td:
            out_p = Path(td) / "clean.json"
            r = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", str(SCRIPTS_DIR / "verify_v27_pages_and_deck.py"), "--out-json", str(out_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"CLI verifier failed: {r.stderr}")
            data = json.loads(out_p.read_text(encoding="ascii"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["status"], "VERISUBNET_V27_PAGES_AND_DECK_VERIFIED")
            self.assertEqual(data["sha256sums_verified_count"], 22)


if __name__ == "__main__":
    unittest.main()

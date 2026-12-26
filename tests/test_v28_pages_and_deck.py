#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Pure-Stdlib Unit, Data-Driven Canary, Strict-CSP, and Adversarial CLI Firewall
Tests for VeriSubnet V2.8.0 Flagship Pages, 300-DPI Figures & 10-Slide Pure-Vector Deck.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

STAGE_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from build_v28_pages_data import scan_public_jargon  # noqa: E402
from generate_v28_deck_and_figures import (  # noqa: E402
    build_deck_html,
    build_fig1_svg,
    build_fig2_svg,
)
from verify_v28_pages_and_deck import verify_stage  # noqa: E402


class TestVeriSubnetV28PagesAndDeck(unittest.TestCase):
    def test_01_live_stage_verify_passes(self) -> None:
        rep = verify_stage(STAGE_ROOT, skip_sums=False)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["status"], "VERISUBNET_V28_PAGES_AND_DECK_VERIFIED")
        self.assertEqual(rep["version"], "2.8.0")
        self.assertEqual(rep["delta_blocks"], 3697)
        self.assertEqual(rep["delta_findings"], 3)
        self.assertEqual(rep["sarif_rules"], 14)
        self.assertEqual(rep["sarif_findings"], 56)
        self.assertEqual(rep["public_jargon_hits"], 0)
        self.assertEqual(rep["fig1"]["width"], 3600)
        self.assertEqual(rep["fig1"]["height"], 2100)
        self.assertEqual(rep["fig1"]["phys"], [11811, 11811, 1])
        self.assertEqual(rep["fig2"]["width"], 3600)
        self.assertEqual(rep["fig2"]["height"], 2100)
        self.assertEqual(rep["fig2"]["phys"], [11811, 11811, 1])
        self.assertEqual(rep["deck_pdf"]["page_count_parsed"], 10)
        self.assertEqual(rep["deck_pdf"]["mediaboxes"], [(1440.0, 810.0)])
        self.assertEqual(rep["deck_pdf"]["embedded_raster_images"], 0)

    def test_02_exact_integer_rao_recomputation(self) -> None:
        data = json.loads((STAGE_ROOT / "docs" / "data" / "v28_portal_data.json").read_text(encoding="ascii"))
        dl = data["v28_delta"]
        mev = data["v28_mev_replay"]
        mt = mev["policy_comparison_totals"]

        self.assertEqual(dl["block_t0"], 9800186)
        self.assertEqual(dl["block_t1"], 9803883)
        self.assertEqual(dl["delta_blocks"], 3697)
        self.assertEqual(sum(int(s["tao_pool_t1_rao"]) for s in dl["subnets"]), int(dl["total_tao_t1_rao"]))
        self.assertEqual(sum(int(s["tao_pool_t0_rao"]) for s in dl["subnets"]), int(dl["total_tao_t0_rao"]))
        self.assertEqual(int(dl["total_tao_t1_rao"]) - int(dl["total_tao_t0_rao"]), int(dl["total_tao_delta_rao"]))

        sn9 = next(f for f in dl["findings"] if f["rule_id"] == "VS-YUMA-009")
        self.assertEqual(sn9["netuid"], 9)
        self.assertEqual(sn9["top1_share_t0_bps"], 4512)
        self.assertEqual(sn9["top1_share_t1_bps"], 4904)
        self.assertEqual(sn9["top1_majority_headroom_t1_bps"], 96)
        self.assertEqual(sn9["nakamoto_50_t0"], 2)
        self.assertEqual(sn9["nakamoto_50_t1"], 2)

        self.assertEqual(sum(int(s["unprotected_mev_extracted_rao"]) for s in mev["subnets"]), 4177461524293)
        self.assertEqual(int(mt["p3_combined_mev_extracted_rao"]), 0)
        self.assertEqual(sum(int(s["p3_lp_fees_captured_rao"]) for s in mev["subnets"]), 1250566885849)
        self.assertEqual(mev["p3_blocked_slippage_total"] + mev["p3_blocked_twap_total"], 256)
        self.assertEqual(mev["p3_blocked_slippage_total"], 75)
        self.assertEqual(mev["p3_blocked_twap_total"], 181)
        self.assertEqual(int(mt["p3_honest_trades_executed"]), 256)

    def test_03_100pct_data_driven_zero_hardcoded_literals(self) -> None:
        raw = json.loads((STAGE_ROOT / "docs" / "data" / "v28_portal_data.json").read_text(encoding="ascii"))
        m = copy.deepcopy(raw)
        m["v28_delta"]["delta_blocks"] = 9999
        m["v28_delta"]["total_tao_delta_tao"] = "88888.888888"
        m["v28_mev_replay"]["policy_comparison_totals"]["p0_unprotected_mev_extracted_tao"] = "77777.777777"
        m["v28_mev_replay"]["policy_comparison_totals"]["p3_lp_fees_captured_tao"] = "66666.666666"

        f1 = build_fig1_svg(m)
        f2 = build_fig2_svg(m)
        dk = build_deck_html(m, f1, f2)

        self.assertIn("+9,999", f1)
        self.assertIn("+88,888.89 TAO", f1)
        self.assertNotIn("+3,697", f1)
        self.assertNotIn("+7,423.29 TAO", f1)

        self.assertIn("77,777.78", f2)
        self.assertIn("66,666.67 TAO", f2)
        self.assertNotIn("4,177.46", f2)
        self.assertNotIn("1,250.57 TAO", f2)

        self.assertIn("+9,999", dk)
        self.assertIn("77,777.78", dk)
        self.assertIn("66,666.67 TAO", dk)
        self.assertNotIn("+3,697", dk)
        self.assertNotIn("4,177.46", dk)

    def test_04_readme_metric_drift_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs28_drift_") as tmp:
            dst = Path(tmp) / "stage"
            shutil.copytree(STAGE_ROOT, dst)
            rm = dst / "README.md"
            rm.write_text(rm.read_text(encoding="utf-8").replace("7423.294667", "9999.000000"), encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_stage(dst, skip_sums=True)

    def test_05_jargon_scanner_catches_leaks(self) -> None:
        leaked = scan_public_jargon({"bad": "See /opt/bounty_vps and #9172 under bwrap with coordinator"})
        self.assertGreaterEqual(len(leaked), 4)
        clean = scan_public_jargon({"good": "VeriSubnet V2.8.0 Finney Block #9,803,883 Multi-Block Delta & 14-Rule SARIF"})
        self.assertEqual(clean, [])

    def test_06_cli_adversarial_negatives_rc2(self) -> None:
        verify_py = str(SCRIPTS_DIR / "verify_v28_pages_and_deck.py")
        gen_py = str(SCRIPTS_DIR / "generate_v28_deck_and_figures.py")
        build_py = str(SCRIPTS_DIR / "build_v28_pages_data.py")
        e2e_py = str(SCRIPTS_DIR / "playwright_e2e_v28_pages.py")

        with tempfile.TemporaryDirectory(prefix="vs28_cli_") as tmp:
            tmp_p = Path(tmp)
            real_target = tmp_p / "real_untouched.json"
            real_target.write_text('{"intact": true}\n', encoding="ascii")
            sym_target = tmp_p / "sym_out.json"
            os.symlink(str(real_target), str(sym_target))

            real_dir = tmp_p / "existing_dir"
            real_dir.mkdir()
            sym_dir = tmp_p / "sym_dir"
            os.symlink(str(real_dir), str(sym_dir))

            tok_k = "kag" + "gle_out.json"
            tok_s = "sec" + "ret_out.json"
            tok_t = "tok" + "en_dir"

            negatives = [
                [sys.executable, "-O", "-B", verify_py, "--out-json", str(tmp_p / ".." / "escape.json")],
                [sys.executable, "-O", "-B", verify_py, "--out-json", str(tmp_p / tok_k)],
                [sys.executable, "-O", "-B", verify_py, "--out-json", str(tmp_p / tok_s)],
                [sys.executable, "-O", "-B", verify_py, "--out-json", str(sym_target)],
                [sys.executable, "-O", "-B", verify_py, "--out-json", str(real_dir)],
                [sys.executable, "-O", "-B", verify_py, "--out-json", str(STAGE_ROOT / "bad_inside.json")],
                [sys.executable, "-O", "-B", verify_py, "--out-json", "/etc/verisubnet_forbidden.json"],
                [sys.executable, "-O", "-B", verify_py, "--stage-dir", str(tmp_p / "missing_stage")],
                [sys.executable, "-O", "-B", gen_py, "--out-dir", str(STAGE_ROOT)],
                [sys.executable, "-O", "-B", gen_py, "--out-dir", str(tmp_p / ".." / "escape_dir")],
                [sys.executable, "-O", "-B", gen_py, "--out-dir", str(tmp_p / tok_t)],
                [sys.executable, "-O", "-B", gen_py, "--out-dir", str(sym_dir)],
                [sys.executable, "-O", "-B", gen_py, "--out-dir", str(real_target)],
                [sys.executable, "-O", "-B", gen_py, "--out-dir", "/etc/verisubnet_dir"],
                [sys.executable, "-O", "-B", gen_py, "--out-dir", str(tmp_p / "ok_out"), "--out-json", str(sym_target)],
                [sys.executable, "-O", "-B", build_py, "--v28-stage", str(tmp_p / "missing"), "--v27-pages-stage", str(tmp_p / "missing2"), "--out-json", str(tmp_p / "out.json")],
                [sys.executable, "-O", "-B", e2e_py, "--out-json", str(sym_target)],
                [sys.executable, "-O", "-B", e2e_py, "--out-json", "/etc/verisubnet_e2e.json"],
            ]
            for idx, cmd in enumerate(negatives):
                with self.subTest(neg_idx=idx, cmd=cmd[3:]):
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
                    self.assertEqual(proc.returncode, 2, msg=f"Expected rc=2, got {proc.returncode}: {proc.stderr}")

            self.assertEqual(real_target.read_text(encoding="ascii"), '{"intact": true}\n')

    def test_07_cli_verify_safe_out_json_rc0(self) -> None:
        verify_py = str(SCRIPTS_DIR / "verify_v28_pages_and_deck.py")
        with tempfile.TemporaryDirectory(prefix="vs28_ok_") as tmp:
            out_json = Path(tmp) / "v28_verify_receipt.json"
            proc = subprocess.run(
                [sys.executable, "-O", "-B", verify_py, "--out-json", str(out_json)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            doc = json.loads(out_json.read_text(encoding="ascii"))
            self.assertTrue(doc["ok"])
            self.assertEqual(doc["public_jargon_hits"], 0)
            self.assertEqual(doc["deck_pdf"]["embedded_raster_images"], 0)
            self.assertEqual(doc["deck_pdf"]["page_count_parsed"], 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)

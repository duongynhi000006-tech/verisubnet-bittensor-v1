#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.6 -- Offline Self-Contained Verification Suite for Flagship Strict-CSP
Pages Portal, 10-Slide Pure-Vector Pitch Deck PDF & 2x 300-DPI Figures.

100% Pure Python 3.10+ stdlib (zero third-party PyPI deps, zero assert, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
STAGE_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from build_v26_pages_data import FORBIDDEN_OUT_TOKENS, sha256_file
from verify_v26_flagship_sync import (
    DPI_300_PPM,
    EXPECTED_STAGE_FILES,
    inspect_pdf_structure,
    inspect_png_header,
    verify_stage,
)


class TestVeriSubnetV26FlagshipSync(unittest.TestCase):
    def test_01_full_verifier_passes_with_sums_and_zero_jargon(self) -> None:
        ok, report = verify_stage(STAGE_ROOT, check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        self.assertEqual(report["status"], "VERISUBNET_V26_FLAGSHIP_SYNC_VERIFIED")
        self.assertEqual(report["sha256sums_verified_count"], len(EXPECTED_STAGE_FILES))
        self.assertEqual(report["public_jargon_hits"], 0)
        self.assertEqual(report["data_summary"]["stress_events"], 6400)
        self.assertEqual(report["data_summary"]["sarif_findings"], 41)
        self.assertEqual(report["data_summary"]["sarif_subnets"], 16)
        self.assertEqual(report["data_summary"]["sarif_rules"], 8)

    def test_02_strict_csp_zero_inline_zero_cdn_and_zero_innerhtml(self) -> None:
        ok, report = verify_stage(STAGE_ROOT, check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        csp = report["csp_audit"]
        self.assertEqual(csp["inline_scripts"], 0)
        self.assertEqual(csp["inline_styles"], 0)
        self.assertEqual(csp["style_attrs"], 0)
        self.assertEqual(csp["on_handlers"], 0)
        self.assertEqual(csp["ext_cdn_refs"], 0)
        self.assertEqual(csp["unsafe_js_calls"], 0)

    def test_03_deck_pdf_10_slides_1440x810pt_and_clickable_uris(self) -> None:
        pdf_p = STAGE_ROOT / "deck" / "verisubnet_v26_hackquest_pitch_deck.pdf"
        info = inspect_pdf_structure(pdf_p)
        self.assertEqual(info["page_count"], 10)
        self.assertGreater(info["bytes"], 200_000)
        self.assertGreaterEqual(len(info["uris"]), 5)
        for w_pt, h_pt in info["mediabox_dims"]:
            self.assertAlmostEqual(w_pt, 1440.0, delta=1.5)
            self.assertAlmostEqual(h_pt, 810.0, delta=1.5)

    def test_04_300dpi_figures_exact_dimensions_phys_and_bit_exact_mirrors(self) -> None:
        for fn in (
            "fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png",
            "fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png",
        ):
            m_p = STAGE_ROOT / "media" / fn
            d_p = STAGE_ROOT / "docs" / "media" / fn
            self.assertEqual(sha256_file(m_p), sha256_file(d_p), msg=f"Mirror mismatch on {fn}")
            info = inspect_png_header(m_p)
            self.assertEqual((info["width"], info["height"]), (3600, 2100))
            self.assertEqual(info["phys"], (DPI_300_PPM, DPI_300_PPM, 1))

    def test_05_data_bundle_honest_scope_and_v26_quantitative_invariants(self) -> None:
        data = json.loads((STAGE_ROOT / "docs" / "data" / "v26_stress_and_sarif_data.json").read_text(encoding="ascii"))
        disc = data["honest_scope_disclosure"]
        self.assertTrue(disc["local_deterministic_64miner_100tempo_stress_verified"])
        self.assertFalse(disc["live_testnet_netuid_registered"])
        self.assertFalse(disc["live_mainnet_tao_claimed"])
        self.assertFalse(disc["onchain_extrinsics_broadcast"])
        self.assertEqual(disc["fabricated_tx_hashes"], 0)

        lat = data["stress"]["measured_latency_scaling"]["depths"]
        self.assertAlmostEqual(lat["L6"]["measured_speedup_x"], 5.194, places=3)
        self.assertAlmostEqual(lat["L12"]["measured_speedup_x"], 10.424, places=3)
        self.assertAlmostEqual(lat["L24"]["measured_speedup_x"], 19.399, places=3)

        sarif = data["sarif"]
        self.assertEqual(sarif["severity_counts"]["CRITICAL"], 9)
        self.assertEqual(sarif["severity_counts"]["HIGH"], 16)
        self.assertEqual(sarif["severity_counts"]["MODERATE"], 16)
        self.assertEqual(len(sarif["findings"]), 41)

    def test_06_node_syntax_check_and_pure_js_crypto_yuma_parity(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            return
        chk = subprocess.run(
            [node_bin, "--check", str(STAGE_ROOT / "docs" / "app.js")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(chk.returncode, 0, msg=f"node --check docs/app.js failed: {chk.stderr}")

        js_probe = (
            f"const C=require({json.dumps(str(STAGE_ROOT / 'docs' / 'lib' / 'verisubnet-crypto.js'))});"
            "const s28=C.simulateYumaCartelExposure(2800,32768,100);"
            "const s50a=C.simulateYumaCartelExposure(5000,32767,100);"
            "const s50b=C.simulateYumaCartelExposure(5000,32768,100);"
            "console.log(JSON.stringify({s28,s50a,s50b}));"
        )
        pr = subprocess.run([node_bin, "-e", js_probe], capture_output=True, text=True, check=False)
        self.assertEqual(pr.returncode, 0, msg=pr.stderr)
        res = json.loads(pr.stdout)
        self.assertEqual(res["s28"]["verisubnet_clipped_drain_rao"], "0")
        self.assertEqual(res["s28"]["rao_conservation_drift"], 0)
        self.assertEqual(res["s50a"]["clipped_cells_per_tempo"], 0)
        self.assertGreater(res["s50b"]["clipped_cells_per_tempo"], 0)
        self.assertEqual(res["s50b"]["cartel_validator_trust_e9"], 0)

    def test_07_zero_github_workflows_and_pure_ascii_lf(self) -> None:
        self.assertFalse((STAGE_ROOT / ".github").exists())
        for rel in EXPECTED_STAGE_FILES:
            if rel.endswith((".png", ".pdf")):
                continue
            raw = (STAGE_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, msg=f"CR byte in {rel}")
            self.assertNotIn(b"\x00", raw, msg=f"NUL byte in {rel}")
            raw.decode("ascii")

    def test_08_negative_output_guards_all_scripts_fail_fast_and_safe_receipt(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v26_flagship_sync.py")
        builder = str(SCRIPTS_DIR / "build_v26_pages_data.py")
        deck_gen = str(SCRIPTS_DIR / "generate_v26_deck_and_figures.py")
        with tempfile.TemporaryDirectory(prefix="vs26_neg_") as tmpdir:
            td = Path(tmpdir)
            for tok in FORBIDDEN_OUT_TOKENS:
                r1 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"out_{tok}.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 2, msg=f"Verifier leaf token '{tok}' not rejected")
                r2 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"dir_{tok}" / "clean.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=f"Verifier parent token '{tok}' not rejected")

            for bad_out in (str(td / "a" / ".." / "b.json"), str(STAGE_ROOT / "forbidden.json")):
                rb = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", bad_out],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rb.returncode, 2, msg=f"Unsafe path not rejected: {bad_out}")

            sym_target = td / "real_target.json"
            sym_link = td / "link_out.json"
            os.symlink(str(sym_target), str(sym_link))
            rs = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_link)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rs.returncode, 2, msg="Symlink output path not rejected")

            # Builder and deck generator must refuse in-stage writes without --allow-stage-write
            r_bld = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    builder,
                    "--v26-stage",
                    str(STAGE_ROOT),
                    "--v25-e2e-stage",
                    str(STAGE_ROOT),
                    "--v25-pages-stage",
                    str(STAGE_ROOT),
                    "--out-json",
                    str(STAGE_ROOT / "blocked.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_bld.returncode, 2)

            r_dk = subprocess.run(
                [sys.executable, "-O", "-B", deck_gen, "--out-dir", str(STAGE_ROOT)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_dk.returncode, 2)

            # Safe external receipt write succeeds
            safe_out = td / "clean_v26_receipt.json"
            r_ok = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(safe_out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ok.returncode, 0, msg=r_ok.stderr)
            payload = json.loads(safe_out.read_text(encoding="ascii"))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["status"], "VERISUBNET_V26_FLAGSHIP_SYNC_VERIFIED")


if __name__ == "__main__":
    unittest.main()

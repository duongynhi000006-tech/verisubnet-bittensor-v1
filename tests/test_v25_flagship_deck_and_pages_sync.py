#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.5 -- Offline Self-Contained Flagship Pitch Deck, 300-DPI Figures & Pages Sync Test Suite.

100% Pure Python 3.10+ stdlib (zero third-party PyPI dependencies, zero assert, zero bare except).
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

from build_v23_pages_data import (
    INC01_FORBIDDEN_TOKENS,
    parse_strict_ascii_json_bytes,
    verify_portal_data_invariants,
)
from generate_v25_deck_and_figures import DPI_300_PPM
from verify_v25_flagship_sync import (
    EXPECTED_STAGE_FILES,
    REQUIRED_PDF_URIS,
    parse_png_ihdr_and_phys,
    verify_stage,
)


class TestVeriSubnetV25FlagshipDeckAndPagesSync(unittest.TestCase):
    def test_01_release_auditor_passes_strict_csp_readme_deck_figures_and_sums(self) -> None:
        ok, report = verify_stage(check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        self.assertEqual(report["status"], "VERISUBNET_V25_FLAGSHIP_DECK_AND_PAGES_SYNC_VERIFIED")
        self.assertEqual(report["public_jargon_hits"], 0)
        self.assertEqual(report["sha256sums_verified_count"], 21)
        self.assertEqual(report["pdf"]["pages"], 10)
        self.assertEqual(report["pdf"]["uris_verified"], len(REQUIRED_PDF_URIS))

    def test_02_builder_verify_only_cli_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(SCRIPTS_DIR / "build_v23_pages_data.py"), "--verify-only"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["status"], "V23_PORTAL_DATA_VERIFIED")
        self.assertEqual(parsed["sarif_findings"], 41)
        self.assertEqual(parsed["finney_block"], 9800186)

    def test_03_js_syntax_and_node_v8_crypto_yuma_parity(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.fail("node binary required for JS syntax and cross-runtime V8 parity verification")

        for rel_js in (
            "docs/lib/verisubnet-crypto.js",
            "docs/explorer-app.js",
            "docs/yuma-scanner-app.js",
        ):
            chk = subprocess.run(
                [node_bin, "--check", str(STAGE_ROOT / rel_js)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, msg=f"node --check failed for {rel_js}: {chk.stderr}")

        node_script = r"""
const fs = require('fs');
const path = require('path');
const root = process.argv[1];
const C = require(path.join(root, 'docs', 'lib', 'verisubnet-crypto.js'));
const data = JSON.parse(fs.readFileSync(path.join(root, 'docs', 'data', 'v23_portal_data.json'), 'utf8'));

const abcHash = C.sha256Bytes(C.asciiBytes('abc'));
if (abcHash !== 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad') {
  throw new Error('SHA-256 KAT mismatch: ' + abcHash);
}
const mk = data.v21.merkle;
const leafHash = C.rfc6962LeafHash(mk.sample_leaf_record);
if (leafHash !== mk.sample_leaf_hash) throw new Error('RFC-6962 leaf mismatch');
if (!C.verifyInclusion(leafHash, mk.sample_leaf_index, mk.tree_size, mk.sample_inclusion_proof, mk.root).ok) {
  throw new Error('RFC-6962 inclusion failed');
}
if (!C.verifyConsistency(mk.checkpoint_mid_size, mk.tree_size, mk.checkpoint_mid_root, mk.root, mk.consistency_proof_mid_to_final).ok) {
  throw new Error('RFC-6962 consistency failed');
}
for (const v of data.finney.ssrf_vectors) {
  if (C.validateRpcUrlStrict(v.url).ok) throw new Error('SSRF bypass not blocked: ' + v.id);
}
const matrix = data.finney.kappa_divergence_sensitivity.levels;
for (const row of matrix) {
  for (const [key, kappaU16] of [['onchain_kappa_32767', 32767], ['strict_kappa_32768', 32768]]) {
    const pyRes = row[key];
    const jsRes = C.simulateYumaCartelExposure(row.cartel_bps, kappaU16, 40);
    if (
      String(pyRes.verisubnet_clipped_drain_rao) !== jsRes.verisubnet_clipped_drain_rao ||
      pyRes.cartel_validator_trust_e9 !== jsRes.cartel_validator_trust_e9 ||
      pyRes.clipped_cells_per_tempo !== jsRes.clipped_cells_per_tempo ||
      pyRes.rao_conservation_drift !== jsRes.rao_conservation_drift
    ) {
      throw new Error('BigInt Yuma parity mismatch at ' + row.cartel_pct + '% kappa=' + kappaU16);
    }
  }
}
console.log(JSON.stringify({ status: 'NODE_V8_PARITY_PASS', levels_checked: matrix.length }));
"""
        proc = subprocess.run(
            [node_bin, "-e", node_script, str(STAGE_ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node V8 parity failed: {proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "NODE_V8_PARITY_PASS")
        self.assertEqual(out["levels_checked"], 4)

    def test_04_png_300dpi_and_10slide_pdf_structure_and_uris(self) -> None:
        for rel in (
            "media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png",
            "media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png",
            "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
        ):
            info = parse_png_ihdr_and_phys(STAGE_ROOT / rel)
            self.assertEqual((info["width"], info["height"]), (3600, 2100), msg=rel)
            self.assertEqual(info["phys"], [DPI_300_PPM, DPI_300_PPM, 1], msg=rel)

        pdf_bytes = (STAGE_ROOT / "deck" / "verisubnet_v25_hackquest_pitch_deck.pdf").read_bytes()
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", pdf_bytes[-128:])
        for uri in REQUIRED_PDF_URIS:
            self.assertIn(uri.encode("ascii"), pdf_bytes, msg=f"Missing /URI in PDF: {uri}")

    def test_05_negative_output_path_guards_across_all_4_scripts(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v25_flagship_sync.py")
        builder = str(SCRIPTS_DIR / "build_v23_pages_data.py")
        generator = str(SCRIPTS_DIR / "generate_v25_deck_and_figures.py")
        pw_script = str(SCRIPTS_DIR / "playwright_e2e_v25_pages.py")

        with tempfile.TemporaryDirectory(prefix="vs25_neg_") as tmpdir:
            td = Path(tmpdir)
            for tok in INC01_FORBIDDEN_TOKENS:
                r1 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"out_{tok}.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 2, msg=f"Verifier filename token '{tok}' not rejected")

                r2 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"dir_{tok}" / "clean.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=f"Verifier parent dir token '{tok}' not rejected")

            # Traversal '..' on builder
            r_trav = subprocess.run(
                [sys.executable, "-O", "-B", builder, "--verify-only", "--out-json", str(td / "a" / ".." / "b.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_trav.returncode, 2)

            # Pre-resolve symlinks (file and parent directory)
            real_f = td / "real.json"
            real_f.write_text("{}", encoding="ascii")
            sym_f = td / "sym.json"
            os.symlink(real_f, sym_f)
            r_sym = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_f)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_sym.returncode, 2)

            real_d = td / "real_d"
            real_d.mkdir()
            sym_d = td / "sym_d"
            os.symlink(real_d, sym_d)
            r_symd = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_d / "clean.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_symd.returncode, 2)

            # Fail-fast generator guards BEFORE Chromium launch
            r_gen_tok = subprocess.run(
                [sys.executable, "-O", "-B", generator, "--out-dir", str(td / "secret_dir")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_gen_tok.returncode, 2)
            r_gen_stage = subprocess.run(
                [sys.executable, "-O", "-B", generator, "--out-dir", str(STAGE_ROOT)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_gen_stage.returncode, 2)

            # Fail-fast Playwright guards BEFORE Chromium launch
            r_pw_stage = subprocess.run(
                [sys.executable, "-O", "-B", pw_script, "--out-json", str(STAGE_ROOT / "forbidden.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pw_stage.returncode, 2)
            r_pw_dir = subprocess.run(
                [sys.executable, "-O", "-B", pw_script, "--screenshot-dir", str(td / "token_shots")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pw_dir.returncode, 2)

    def test_06_root_readme_exists_zero_github_and_pure_ascii_lf(self) -> None:
        self.assertTrue((STAGE_ROOT / "README.md").is_file())
        self.assertFalse((STAGE_ROOT / ".github").exists())
        for rel in EXPECTED_STAGE_FILES:
            if rel.endswith(".png") or rel.endswith(".pdf"):
                continue
            raw = (STAGE_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, msg=f"CR byte in {rel}")
            self.assertNotIn(b"\x00", raw, msg=f"NUL byte in {rel}")
            raw.decode("ascii")

    def test_07_data_json_strict_ascii_and_invariants(self) -> None:
        raw = (STAGE_ROOT / "docs" / "data" / "v23_portal_data.json").read_bytes()
        parsed = parse_strict_ascii_json_bytes(raw, label="v23_portal_data.json")
        ok, errs = verify_portal_data_invariants(parsed)
        self.assertTrue(ok, msg=f"Portal data invariants failed: {errs}")


if __name__ == "__main__":
    unittest.main()

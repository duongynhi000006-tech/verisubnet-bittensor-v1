#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.4 -- Offline Self-Contained README & Pages Sync Verification Suite.

100% Pure Python 3.10+ stdlib (zero third-party dependencies, zero assert, zero bare except).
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
from verify_v24_pages_sync import verify_stage


class TestVeriSubnetV24ReadmeAndPagesSync(unittest.TestCase):
    def test_01_release_auditor_passes_strict_csp_readme_and_sums(self) -> None:
        ok, report = verify_stage(check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        self.assertEqual(report["status"], "VERISUBNET_V24_README_AND_PAGES_SYNC_VERIFIED")
        self.assertEqual(report["public_jargon_hits"], 0)
        self.assertEqual(report["figure_png_dims"], [3600, 2100])
        self.assertEqual(report["sha256sums_verified_count"], 17)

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

    def test_04_negative_output_path_guards_across_all_scripts(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v24_pages_sync.py")
        builder = str(SCRIPTS_DIR / "build_v23_pages_data.py")
        pw_script = str(SCRIPTS_DIR / "playwright_e2e_v24_pages.py")
        with tempfile.TemporaryDirectory(prefix="vs24_neg_") as tmpdir:
            td = Path(tmpdir)
            for tok in INC01_FORBIDDEN_TOKENS:
                r1 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"out_{tok}.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 2, msg=f"Filename token '{tok}' not rejected")

                r2 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"dir_{tok}" / "clean.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=f"Parent dir token '{tok}' not rejected")

            # Traversal '..' and pre-resolve symlinks
            r_trav = subprocess.run(
                [sys.executable, "-O", "-B", builder, "--verify-only", "--out-json", str(td / "a" / ".." / "b.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_trav.returncode, 2)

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

            # Fail-fast protected-stage write rejected BEFORE browser launch in Playwright harness
            r_pw_stage = subprocess.run(
                [sys.executable, "-O", "-B", pw_script, "--out-json", str(STAGE_ROOT / "forbidden.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pw_stage.returncode, 2)
            r_pw_dir = subprocess.run(
                [sys.executable, "-O", "-B", pw_script, "--screenshot-dir", str(td / "secret_shots")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pw_dir.returncode, 2)

    def test_05_root_readme_exists_and_no_github_workflows(self) -> None:
        self.assertTrue((STAGE_ROOT / "README.md").is_file())
        self.assertFalse((STAGE_ROOT / ".github").exists())

    def test_06_data_json_strict_ascii_and_invariants(self) -> None:
        raw = (STAGE_ROOT / "docs" / "data" / "v23_portal_data.json").read_bytes()
        parsed = parse_strict_ascii_json_bytes(raw, label="v23_portal_data.json")
        ok, errs = verify_portal_data_invariants(parsed)
        self.assertTrue(ok, msg=f"Portal data invariants failed: {errs}")


if __name__ == "__main__":
    unittest.main()

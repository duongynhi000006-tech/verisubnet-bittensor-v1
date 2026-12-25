#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.3 -- Offline Self-Contained Verification & Cross-Runtime Parity Test Suite.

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
from verify_v23_pages_release import verify_stage


class TestVeriSubnetV23PagesPortal(unittest.TestCase):
    def test_01_release_auditor_passes_strict_csp_and_sums(self) -> None:
        ok, report = verify_stage(check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        self.assertEqual(report["status"], "VERISUBNET_V23_PAGES_PORTAL_VERIFIED")
        self.assertEqual(report["public_jargon_hits"], 0)
        self.assertEqual(report["figure_png_dims"], [3600, 2100])
        self.assertGreaterEqual(report["sha256sums_verified_count"], 17)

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

// 1. FIPS 180-4 SHA-256 known-answer vector ("abc")
const abcHash = C.sha256Bytes(C.asciiBytes('abc'));
if (abcHash !== 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad') {
  throw new Error('SHA-256 KAT mismatch: ' + abcHash);
}

// 2. RFC-6962 inclusion + consistency + tamper rejection
const mk = data.v21.merkle;
const leafHash = C.rfc6962LeafHash(mk.sample_leaf_record);
if (leafHash !== mk.sample_leaf_hash) {
  throw new Error('RFC-6962 leafHash mismatch');
}
const inc = C.verifyInclusion(leafHash, mk.sample_leaf_index, mk.tree_size, mk.sample_inclusion_proof, mk.root);
if (!inc.ok) throw new Error('RFC-6962 inclusion failed');
const cons = C.verifyConsistency(mk.checkpoint_mid_size, mk.tree_size, mk.checkpoint_mid_root, mk.root, mk.consistency_proof_mid_to_final);
if (!cons.ok) throw new Error('RFC-6962 consistency failed');
const badRec = JSON.parse(JSON.stringify(mk.sample_leaf_record));
badRec.weights_u16[2] = 1;
const badInc = C.verifyInclusion(C.rfc6962LeafHash(badRec), mk.sample_leaf_index, mk.tree_size, mk.sample_inclusion_proof, mk.root);
if (badInc.ok) throw new Error('Tampered RFC-6962 leaf unexpectedly accepted');

// 3. 13/13 SSRF bypass vectors rejected + 2 official hosts allowed
for (const v of data.finney.ssrf_vectors) {
  const r = C.validateRpcUrlStrict(v.url);
  if (r.ok) throw new Error('SSRF bypass not rejected: ' + v.id);
}
if (!C.validateRpcUrlStrict('https://entrypoint-finney.opentensor.ai:443').ok) {
  throw new Error('Official Finney host rejected');
}
if (!C.validateRpcUrlStrict('https://test.finney.opentensor.ai:443').ok) {
  throw new Error('Official Testnet host rejected');
}

// 4. Bit-exact parity of BigInt simulateYumaCartelExposure vs pinned Python metrics.py matrix
const matrix = data.finney.kappa_divergence_sensitivity.levels;
for (const row of matrix) {
  for (const [key, kappaU16] of [['onchain_kappa_32767', 32767], ['strict_kappa_32768', 32768]]) {
    const pyRes = row[key];
    const jsRes = C.simulateYumaCartelExposure(row.cartel_bps, kappaU16, 40);
    const fields = [
      ['total_emission_rao', String(pyRes.total_emission_rao), jsRes.total_emission_rao],
      ['total_distributed_rao', String(pyRes.total_distributed_rao), jsRes.total_distributed_rao],
      ['verisubnet_clipped_drain_rao', String(pyRes.verisubnet_clipped_drain_rao), jsRes.verisubnet_clipped_drain_rao],
      ['honest_miner_emission_rao', String(pyRes.honest_miner_emission_rao), jsRes.honest_miner_emission_rao],
      ['cartel_validator_trust_e9', pyRes.cartel_validator_trust_e9, jsRes.cartel_validator_trust_e9],
      ['clipped_cells_per_tempo', pyRes.clipped_cells_per_tempo, jsRes.clipped_cells_per_tempo],
      ['rao_conservation_drift', pyRes.rao_conservation_drift, jsRes.rao_conservation_drift],
      ['regime', pyRes.regime, jsRes.regime]
    ];
    for (const [name, expVal, gotVal] of fields) {
      if (expVal !== gotVal) {
        throw new Error(`Parity mismatch at ${row.cartel_pct}% kappa=${kappaU16} ${name}: py=${expVal} js=${gotVal}`);
      }
    }
  }
}

console.log(JSON.stringify({ status: 'NODE_V8_PARITY_PASS', levels_checked: matrix.length, ssrf_blocked: data.finney.ssrf_vectors.length }));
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
        self.assertEqual(out["ssrf_blocked"], 13)

    def test_04_negative_inc01_traversal_symlink_and_protected_stage_guards(self) -> None:
        builder = str(SCRIPTS_DIR / "build_v23_pages_data.py")
        with tempfile.TemporaryDirectory(prefix="vs23_neg_") as tmpdir:
            td = Path(tmpdir)
            # 7/7 INC-01 tokens in filename AND leaf parent dir
            for tok in INC01_FORBIDDEN_TOKENS:
                bad_file = td / f"out_{tok}_report.json"
                r1 = subprocess.run(
                    [sys.executable, "-O", "-B", builder, "--verify-only", "--out-json", str(bad_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 2, msg=f"INC-01 filename token '{tok}' was not rejected")

                bad_dir_file = td / f"dir_{tok}_sub" / "clean.json"
                r2 = subprocess.run(
                    [sys.executable, "-O", "-B", builder, "--verify-only", "--out-json", str(bad_dir_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=f"INC-01 parent dir token '{tok}' was not rejected")

            # '..' traversal
            r_trav = subprocess.run(
                [sys.executable, "-O", "-B", builder, "--verify-only", "--out-json", str(td / "sub" / ".." / "x.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_trav.returncode, 2, msg="Path traversal '..' was not rejected")

            # Pre-resolve symlink target and symlink parent
            real_target = td / "real.json"
            real_target.write_text("{}", encoding="ascii")
            sym_target = td / "link_out.json"
            os.symlink(real_target, sym_target)
            r_sym = subprocess.run(
                [sys.executable, "-O", "-B", builder, "--verify-only", "--out-json", str(sym_target)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_sym.returncode, 2, msg="Symlink output target was not rejected")

            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            os.symlink(real_dir, sym_dir)
            r_symdir = subprocess.run(
                [sys.executable, "-O", "-B", builder, "--verify-only", "--out-json", str(sym_dir / "clean.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_symdir.returncode, 2, msg="Symlink parent directory was not rejected")

            # Protected stage root write rejected
            r_stage = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    builder,
                    "--verify-only",
                    "--out-json",
                    str(STAGE_ROOT / "clean_outside_test.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_stage.returncode, 2, msg="Protected stage root write was not rejected")

    def test_05_non_conflicting_overlay_and_data_json_invariants(self) -> None:
        self.assertFalse((STAGE_ROOT / "README.md").exists())
        self.assertFalse((STAGE_ROOT / ".github").exists())
        self.assertTrue((STAGE_ROOT / "README_PAGES_V23_UPGRADE.md").is_file())
        raw = (STAGE_ROOT / "docs" / "data" / "v23_portal_data.json").read_bytes()
        parsed = parse_strict_ascii_json_bytes(raw, label="v23_portal_data.json")
        ok, errs = verify_portal_data_invariants(parsed)
        self.assertTrue(ok, msg=f"Portal data invariants failed: {errs}")

    def test_06_no_duplicate_keys_or_nonfinite_accepted(self) -> None:
        with self.assertRaises(ValueError):
            parse_strict_ascii_json_bytes(b'{"a":1,"a":2}', label="dup_test")
        with self.assertRaises(ValueError):
            parse_strict_ascii_json_bytes(b'{"a":NaN}', label="nan_test")


if __name__ == "__main__":
    unittest.main()

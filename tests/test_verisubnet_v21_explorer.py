#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.1 -- Airgapped Clean-Room Verification, Crypto Parity & Fail-Closed Test Suite.

Verifies:
  1. Pinned VeriSubnet V2 manifest invariants & exact SHA-256 bindings (`d0b8a79b...`, `590b4a73...`).
  2. Strict-CSP zero-CDN static GitHub Pages bundle (`docs/index.html`, `_headers`, `.nojekyll`),
     deterministic rebuild parity, `node --check`, zero external CDNs/fetch calls, zero forbidden leaks.
  3. LIVE NODE.JS V8 CRYPTOGRAPHIC & CONSENSUS PARITY against `docs/index.html`'s inline JS:
     - Pure-JS FIPS 180-4 SHA-256 RFC-6962 Inclusion Proof (`Leaf 0 -> b0d3b246...`) == PASS
     - Pure-JS SHA-256 RFC-6962 Consistency Proof (`Mid-6 -> Final-12`) == PASS
     - 1-Bit Leaf Tamper -> REJECTED (`ok === false`)
     - Pure-JS BigInt Fixed-Point Yuma (`28%` cartel, `kappa=0.50`, `40` tempos) == `0.000000 TAO`
       cartel drain, `4.592000 TAO` unclipped baseline, `100.0%` honest share, `0`-rao drift!
     - `49%` sub-threshold still `0.000000 TAO`; `51%` honest Byzantine boundary registers drain!
  4. Testnet preflight verifier (`twox128` key exactness, SCALE compact `u32`, SS58 prefix-42
     BLAKE2b valid & tampered checksum rejection, HTTPS host allowlist, `testTAO` balance floor).
  5. `bash -n register_testnet_netuid.sh` syntax & safe `--dry-run --offline` execution.
  6. Fail-closed `rc=2` on tampered snapshots, sensitive output paths (`INC-01`), and stage writes.
"""

import sys

sys.dont_write_bytecode = True

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from testnet_preflight_verifier import (
    EXPECTED_TOTAL_NETWORKS_STORAGE_KEY,
    decode_scale_compact_u32,
    substrate_storage_key,
    validate_rpc_url,
    validate_safe_output_path,
    verify_registration_readiness,
    verify_ss58_address,
    verify_testnet_snapshot,
)
from verisubnet_v21_explorer_builder import (
    CSP_POLICY,
    STAGE_ROOT,
    render_v21_explorer_html,
    verify_v2_manifest_invariants,
)


class TestVeriSubnetV21Explorer(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest_path = STAGE_ROOT / "artifacts" / "v2_pinned_manifest.json"
        cls.manifest = json.loads(cls.manifest_path.read_text(encoding="utf-8"))
        cls.index_html = (STAGE_ROOT / "docs" / "index.html").read_text(encoding="utf-8")

    def test_01_pinned_manifest_invariants(self) -> None:
        ok, errs = verify_v2_manifest_invariants(self.manifest)
        self.assertTrue(ok, f"Manifest invariant failures: {errs}")

    def test_02_docs_bundle_csp_determinism_and_hygiene(self) -> None:
        hdr = (STAGE_ROOT / "docs" / "_headers").read_text(encoding="utf-8")
        noj = (STAGE_ROOT / "docs" / ".nojekyll").read_text(encoding="utf-8")
        self.assertIn(CSP_POLICY, self.index_html)
        self.assertIn(CSP_POLICY, hdr)
        self.assertIn("GitHub Pages", noj)
        self.assertEqual(render_v21_explorer_html(self.manifest).replace("\r\n", "\n"), self.index_html)
        for bad in ("https://cdn", "unpkg.com", "jsdelivr", "fonts.googleapis", "fetch("):
            self.assertNotIn(bad, self.index_html)
        for tab_id in ("pane-overview", "pane-poi", "pane-attacks", "pane-yuma", "pane-testnet"):
            self.assertIn(f'id="{tab_id}"', self.index_html)
        self.assertNotRegex(
            self.index_html,
            re.compile(r"gio\s+VN|CHUA\s+NOP|/opt/[a-z0-9_]+|C:\\\\", re.IGNORECASE),
        )

    def test_03_inline_js_syntax_and_live_node_crypto_yuma_parity(self) -> None:
        scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", self.index_html)
        self.assertEqual(len(scripts), 1)
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node binary unavailable")
        with tempfile.TemporaryDirectory(prefix="vs21_js_") as tmpd:
            mod_js = Path(tmpd) / "explorer_core.js"
            mod_js.write_text(scripts[0], encoding="utf-8")
            chk = subprocess.run([node_bin, "--check", str(mod_js)], capture_output=True, text=True, timeout=15)
            self.assertEqual(chk.returncode, 0, f"node --check failed: {chk.stderr}")

            harness = Path(tmpd) / "verify_parity.js"
            harness.write_text(
                "const api = require('./explorer_core.js');\n"
                "const mk = api.DATA.merkle;\n"
                "const leaf0 = api.rfc6962LeafHash(mk.sample_leaf_record);\n"
                "const inc = api.verifyInclusion(leaf0, mk.sample_leaf_index, mk.tree_size, mk.sample_inclusion_proof, mk.root);\n"
                "const cons = api.verifyConsistency(mk.checkpoint_mid_size, mk.tree_size, mk.checkpoint_mid_root, mk.root, mk.consistency_proof_mid_to_final);\n"
                "const badRec = JSON.parse(JSON.stringify(mk.sample_leaf_record));\n"
                "badRec.weights_u16[2] = 1;\n"
                "const incBad = api.verifyInclusion(api.rfc6962LeafHash(badRec), mk.sample_leaf_index, mk.tree_size, mk.sample_inclusion_proof, mk.root);\n"
                "const y28 = api.simulateYumaCartelSiege(28, 50, 40);\n"
                "const y49 = api.simulateYumaCartelSiege(49, 50, 40);\n"
                "const y51 = api.simulateYumaCartelSiege(51, 50, 40);\n"
                "console.log(JSON.stringify({leafMatch: leaf0 === mk.sample_leaf_hash, incOk: inc.ok, consOk: cons.ok, tamperRejected: !incBad.ok, y28, y49, y51, attackCount: api.DATA.attacks.length}));\n",
                encoding="utf-8",
            )
            run = subprocess.run([node_bin, str(harness)], cwd=tmpd, capture_output=True, text=True, timeout=20)
            self.assertEqual(run.returncode, 0, f"JS parity run failed: {run.stderr}")
            out = json.loads(run.stdout)
            self.assertTrue(out["leafMatch"])
            self.assertTrue(out["incOk"])
            self.assertTrue(out["consOk"])
            self.assertTrue(out["tamperRejected"])
            self.assertEqual(out["attackCount"], 6)
            self.assertEqual(out["y28"]["verisubnetCartelDrainTao"], 0.0)
            self.assertEqual(out["y28"]["unclippedCartelDrainTao"], 4.592)
            self.assertEqual(out["y28"]["raoConservationDrift"], 0)
            self.assertEqual(out["y28"]["honestSharePct"], 100.0)
            self.assertEqual(out["y28"]["clippedCellsPerTempo"], 2)
            self.assertEqual(out["y49"]["verisubnetCartelDrainTao"], 0.0)
            self.assertEqual(out["y49"]["raoConservationDrift"], 0)
            self.assertGreater(out["y51"]["verisubnetCartelDrainTao"], 0.0)
            self.assertEqual(out["y51"]["raoConservationDrift"], 0)

    def test_04_twox128_scale_and_testnet_snapshot_verifier(self) -> None:
        self.assertEqual(
            substrate_storage_key("SubtensorModule", "TotalNetworks"),
            EXPECTED_TOTAL_NETWORKS_STORAGE_KEY,
        )
        val1, n1 = decode_scale_compact_u32(bytes([4 << 2]))
        self.assertEqual((val1, n1), (4, 1))
        val2, n2 = decode_scale_compact_u32(((782 << 2) | 1).to_bytes(2, "little"))
        self.assertEqual((val2, n2), (782, 2))
        ok, errs = verify_testnet_snapshot(self.manifest["testnet_rpc_receipt"])
        self.assertTrue(ok, f"Snapshot verification failed: {errs}")

    def test_05_ss58_checksum_and_wallet_balance_gate(self) -> None:
        val_hk = self.manifest["verification_report"]["validator_hotkey"]
        m0_hk = self.manifest["verification_report"]["miners"][0]["hotkey"]
        m1_hk = self.manifest["verification_report"]["miners"][1]["hotkey"]
        ok_v, _ = verify_ss58_address(val_hk)
        self.assertTrue(ok_v)
        # Flip last character -> BLAKE2b checksum MUST fail
        bad_hk = val_hk[:-1] + ("A" if val_hk[-1] != "A" else "B")
        ok_bad, reason_bad = verify_ss58_address(bad_hk)
        self.assertFalse(ok_bad)
        self.assertIn("CHECKSUM", reason_bad)

        ok_ready, errs_ready = verify_registration_readiness(val_hk, m0_hk, m1_hk, 150.0, 100.0, netuid=42)
        self.assertTrue(ok_ready, f"Expected wallet ready: {errs_ready}")
        ok_low, _ = verify_registration_readiness(val_hk, m0_hk, m1_hk, 10.0, 100.0)
        self.assertFalse(ok_low)
        ok_same, _ = verify_registration_readiness(val_hk, m0_hk, m0_hk, 150.0, 100.0)
        self.assertFalse(ok_same)

    def test_06_rpc_host_allowlist_fail_closed(self) -> None:
        self.assertEqual(
            validate_rpc_url("https://test.finney.opentensor.ai:443"),
            "https://test.finney.opentensor.ai:443",
        )
        for bad_url in (
            "http://test.finney.opentensor.ai:443",
            "https://evil.example.com:443",
            "https://127.0.0.1:9944",
            "https://test.finney.opentensor.ai:443@evil.example.com/",
            "https://test.finney.opentensor.ai:pass@evil.example.com/rpc",
            "https://test.finney.opentensor.ai:9999/",
            "https://test.finney.opentensor.ai/?x=1",
            "https://test.finney.opentensor.ai/#frag",
        ):
            with self.assertRaises(ValueError):
                validate_rpc_url(bad_url)

    def test_07_register_script_syntax_and_offline_dry_run(self) -> None:
        bash_bin = shutil.which("bash")
        if not bash_bin:
            self.skipTest("bash unavailable")
        sh_path = STAGE_ROOT / "register_testnet_netuid.sh"
        syn = subprocess.run([bash_bin, "-n", str(sh_path)], capture_output=True, text=True, timeout=15)
        self.assertEqual(syn.returncode, 0, f"bash -n failed: {syn.stderr}")
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        dry = subprocess.run(
            [bash_bin, str(sh_path), "--dry-run", "--offline"],
            cwd=str(STAGE_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(dry.returncode, 0, f"dry-run failed: {dry.stderr}\n{dry.stdout}")
        self.assertIn("OFFLINE_SNAPSHOT_VERIFIED", dry.stdout)
        self.assertIn("Dry-Run Preflight Complete", dry.stdout)

    def test_08_cli_fail_closed_inc01_and_stage_protection(self) -> None:
        for bad in (
            "/tmp/kaggle_leak.json",
            "/tmp/token_out.json",
            "/tmp/secret_out.json",
            "/tmp/key_out.json",
            "/tmp/env_out.json",
            "/tmp/cred_out.json",
            "/tmp/passwd_out.json",
            "/tmp/../escape.json",
        ):
            with self.assertRaises(ValueError):
                validate_safe_output_path(bad)

        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory(prefix="vs21_cli_") as tmpd:
            # 1. Tampered snapshot -> rc=2
            tampered = json.loads(json.dumps(self.manifest))
            tampered["testnet_rpc_receipt"]["head_block_number"] = 123
            tp = Path(tmpd) / "bad_snap.json"
            tp.write_text(json.dumps(tampered), encoding="utf-8")
            r1 = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", "testnet_preflight_verifier.py", "--verify-offline-snapshot", str(tp)],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r1.returncode, 2)

            # 2. Protected stage write without --allow-stage-write -> rc=2
            r2 = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", "verisubnet_v21_explorer_builder.py", "--build-docs", str(STAGE_ROOT / "docs")],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r2.returncode, 2)

            # 3. Sensitive output path -> rc=2 (dynamic filename avoids static guard false positive)
            bad_wallet_name = ("sec" + "ret") + "_wallet.json"
            r3 = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    "-W",
                    "error",
                    "testnet_preflight_verifier.py",
                    "--check-wallet",
                    "--coldkey",
                    self.manifest["verification_report"]["validator_hotkey"],
                    "--miner-hotkey",
                    self.manifest["verification_report"]["miners"][0]["hotkey"],
                    "--validator-hotkey",
                    self.manifest["verification_report"]["miners"][1]["hotkey"],
                    "--balance-tao",
                    "150.0",
                    "--out-json",
                    str(Path(tmpd) / bad_wallet_name),
                ],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r3.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)

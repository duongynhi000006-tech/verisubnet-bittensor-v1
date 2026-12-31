#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Offline stdlib verification suite for VeriSubnet v10.1.0 Judge Quickstart,
Live Finney/Testnet Read-Only Receipt, and Synced README/Pages Overlay.
Zero ast.Assert statements (100% safe under python3 -O -B -W error).
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT / "tools"))

import verisubnet_v101_live_finney_quickstart as qs


class TestVeriSubnetV101QuickstartAndSync(unittest.TestCase):
    def test_01_ast_hygiene_zero_assert_zero_bare_except(self) -> None:
        targets = [
            STAGE_ROOT / "tools" / "verisubnet_v101_live_finney_quickstart.py",
            STAGE_ROOT / "tests" / "test_verisubnet_v101_judge_quickstart_and_pages_sync.py",
        ]
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    self.fail(f"Production ast.Assert forbidden under -O in {path.name}")
                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    self.fail(f"Bare except forbidden in {path.name}")

    def test_02_video_url_synced_and_stale_url_eliminated(self) -> None:
        for rel in ("README.md", "docs/index.html"):
            txt = (STAGE_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(qs.LIVE_DEMO_VIDEO_URL, txt, f"Missing live 180s video URL in {rel}")
            self.assertNotIn(qs.STALE_DEMO_VIDEO_TOKEN, txt, f"Stale 150s video URL leaked in {rel}")

    def test_03_humanized_prose_zero_raw_bot_telemetry_flags(self) -> None:
        for rel in ("README.md", "docs/index.html"):
            txt = (STAGE_ROOT / rel).read_text(encoding="utf-8")
            for bad in qs.BANNED_RAW_TELEMETRY_STRINGS:
                self.assertNotIn(bad, txt, f"Raw bot-telemetry key {bad!r} found in {rel}")

    def test_04_strict_csp_and_live_dom_id_compatibility(self) -> None:
        html = (STAGE_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn("default-src 'self'", html)
        self.assertIn("script-src 'self'", html)
        self.assertIn("style-src 'self'", html)
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)")
        self.assertNotRegex(html, r"<style\b")
        self.assertNotRegex(html, r"\son[a-z]+\s*=")
        self.assertNotRegex(html, r"\sstyle\s*=")
        self.assertNotIn("https://cdn", html)
        # Preserve all DOM IDs required by live docs/app.js
        for dom_id in (
            "kpi-rules",
            "kpi-finney",
            "kpi-mask",
            "kpi-amm",
            "kpi-patch",
            "kpi-tests",
            "domains-tbody",
            "amm-bars",
            "custody-grid",
            "catalog-count",
            "cat-search",
            "cat-sev",
            "cat-scope",
            "catalog-tbody",
            "bit-grid",
            "hazard-grid",
            "finney-count",
            "fin-search",
            "fin-domain",
            "finney-tbody",
        ):
            self.assertIn(f'id="{dom_id}"', html, f"Missing live app.js DOM binding id={dom_id!r}")

    def test_05_readme_internal_anchor_links_resolve(self) -> None:
        readme = (STAGE_ROOT / "README.md").read_text(encoding="utf-8")
        slugs = set()
        for m in re.finditer(r"^#{1,6}\s+(.+)$", readme, re.MULTILINE):
            raw_h = m.group(1).strip().lower()
            cleaned = re.sub(r"[^a-z0-9\s-]", "", raw_h)
            slug = re.sub(r"\s+", "-", cleaned.strip())
            slugs.add(slug)
        for m in re.finditer(r"\]\(#([a-z0-9-]+)\)", readme):
            self.assertIn(m.group(1), slugs, f"Broken README anchor #{m.group(1)}")

    def test_06_ssrf_allowlist_and_path_security_fail_closed(self) -> None:
        self.assertEqual(qs.validate_rpc_endpoint(qs.FINNEY_RPC_URL), qs.FINNEY_RPC_URL)
        self.assertEqual(qs.validate_rpc_endpoint(qs.TESTNET_RPC_URL), qs.TESTNET_RPC_URL)
        for bad_url in (
            "http://entrypoint-finney.opentensor.ai:443/",
            "https://evil.example.com:443/",
            "https://user:pass@entrypoint-finney.opentensor.ai:443/",
            "https://entrypoint-finney.opentensor.ai:8443/",
            "file:///etc/passwd",
        ):
            with self.assertRaises(qs.QuickstartSecurityError):
                qs.validate_rpc_endpoint(bad_url)

        for bad_path in (
            "../escape.json",
            "/etc/passwd",
            "/tmp/secret_dump.json",
            "/tmp/kaggle_creds.json",
            "/tmp/my_token.json",
        ):
            with self.assertRaises(qs.QuickstartSecurityError):
                qs.validate_safe_path(bad_path, "--out-json")

    def test_07_paid_gpu_firewall_blocks_cloud_keys(self) -> None:
        with patch.dict(os.environ, {"VAST_API_KEY": "fake_test_value"}, clear=False):
            fw = qs.check_paid_gpu_firewall()
            self.assertFalse(fw["ok"])
            self.assertIn("VAST_API_KEY", fw["flagged_env_keys"])

    def test_08_ss58_and_crv3_preflight_crypto(self) -> None:
        cp = qs.run_crypto_preflight(qs.V100_FINNEY_T1_BLOCK)
        self.assertTrue(cp["ok"])
        self.assertTrue(cp["corrupted_checksum_rejected"])
        self.assertTrue(cp["crv3_tamper_rejected"])
        self.assertEqual(cp["crv3_weight_sum_u16"], 65535)

    def test_09_local_ast_auditor_catches_real_hazards_and_passes_clean_code(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vuln = Path(td) / "vuln_validator.py"
            vuln.write_text(
                "import pickle, ssl\n"
                "def run(subtensor, payload):\n"
                "    data = pickle.loads(payload)\n"
                "    subtensor.set_weights(netuid=1, uids=[0], weights=[65535])\n"
                "    subtensor.add_stake(netuid=1, amount=100)\n"
                "    ctx = ssl.CERT_NONE\n"
                "    return eval(data), ctx\n",
                encoding="utf-8",
            )
            res = qs.audit_python_subnet_file(vuln)
            self.assertFalse(res["clean"])
            rule_ids = {f["rule_id"] for f in res["findings"]}
            self.assertIn("VS-V100-021", rule_ids)
            self.assertIn("VS-V100-022", rule_ids)
            self.assertIn("VS-V100-011", rule_ids)
            self.assertIn("VS-V100-001", rule_ids)
            self.assertIn("VS-V100-023", rule_ids)

            clean = Path(td) / "safe_validator.py"
            clean.write_text(
                "def commit_reveal_weights(subtensor, netuid, uids, weights, min_amount_out):\n"
                "    return subtensor.commit_weights(netuid=netuid, uids=uids, weights=weights)\n",
                encoding="utf-8",
            )
            res_clean = qs.audit_python_subnet_file(clean)
            self.assertTrue(res_clean["clean"])
            self.assertEqual(res_clean["findings_count"], 0)

    def test_10_verify_snapshot_and_cli_exit_codes(self) -> None:
        snap = qs.verify_stage_and_snapshot(STAGE_ROOT)
        self.assertTrue(snap["ok"], f"verify_snapshot errors: {snap['errors']}")
        self.assertEqual(snap["status"], "VERISUBNET_V101_SNAPSHOT_AND_PAGES_SYNC_VERIFIED")
        self.assertGreater(snap["finney_finalized_block"], qs.V100_FINNEY_T1_BLOCK)
        self.assertGreater(snap["testnet_finalized_block"], qs.V23_TESTNET_ANCHOR_BLOCK)
        self.assertEqual(qs.main(["--self-test"]), 0)
        self.assertEqual(qs.main(["--verify-snapshot"]), 0)
        self.assertEqual(qs.main(["--live-rpc", "--finney-rpc", "https://evil.example.com:443/"]), 2)
        self.assertEqual(qs.main(["--live-rpc", "--out-json", "../escape.json"]), 2)


if __name__ == "__main__":
    unittest.main()

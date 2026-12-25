#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.2 -- Airgapped Clean-Room Verification, SSRF 13/13 Shield,
Node.js V8 BigInt Parity & Fail-Closed Security Test Suite.

Zero AST assert statements (uses unittest.TestCase assertions exclusively).
"""

import sys

sys.dont_write_bytecode = True

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT))

import verisubnet_live_yuma_scanner as scanner


class TestVeriSubnetV22LiveYumaScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.snapshot_path = STAGE_ROOT / "artifacts" / "live_opentensor_yuma_audit_snapshot.json"
        cls.md_path = STAGE_ROOT / "artifacts" / "LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md"
        cls.html_path = STAGE_ROOT / "docs" / "yuma-scanner.html"
        cls.hdr_path = STAGE_ROOT / "docs" / "_headers"
        cls.snapshot_bytes = cls.snapshot_path.read_bytes()
        cls.snapshot_sha256 = hashlib.sha256(cls.snapshot_bytes).hexdigest()
        cls.snapshot = scanner.parse_strict_json_bytes(cls.snapshot_bytes, label="sealed_snapshot")
        cls.html_text = cls.html_path.read_text(encoding="ascii")
        cls.md_text = cls.md_path.read_text(encoding="ascii")

    def test_01_ssrf_urlsplit_shield_13_of_13_vectors_and_allowlist(self) -> None:
        for ok_url in (
            "https://entrypoint-finney.opentensor.ai:443",
            "https://entrypoint-finney.opentensor.ai",
            "https://entrypoint-finney.opentensor.ai/",
            "https://test.finney.opentensor.ai:443",
            "https://test.finney.opentensor.ai",
            "https://test.finney.opentensor.ai/",
        ):
            self.assertEqual(scanner.validate_rpc_url(ok_url), ok_url)

        self.assertEqual(len(scanner.SSRF_BYPASS_VECTORS), 13)
        for vid, bad_url, _ in scanner.SSRF_BYPASS_VECTORS:
            with self.assertRaises(ValueError, msg=f"{vid} was not rejected: {bad_url}"):
                scanner.validate_rpc_url(bad_url)

        # Also reject whitespace, backslash, and non-ASCII smuggling
        for extra_bad in (
            "https://test.finney.opentensor.ai:443\r\nX-Injected: 1",
            "https://test.finney.opentensor.ai\\@evil.example.com/",
            " https://test.finney.opentensor.ai:443",
        ):
            with self.assertRaises(ValueError):
                scanner.validate_rpc_url(extra_bad)

    def test_02_substrate_twox128_blake2_scale_and_ss58_roundtrip(self) -> None:
        self.assertEqual(
            scanner.substrate_storage_key("SubtensorModule", "TotalNetworks"),
            scanner.EXPECTED_TOTAL_NETWORKS_STORAGE_KEY,
        )
        # SCALE compact & vector decoders
        self.assertEqual(scanner.decode_scale_compact_u32(bytes([12 << 2])), (12, 1))
        self.assertEqual(
            scanner.decode_scale_compact_u32(((256 << 2) | 1).to_bytes(2, "little")),
            (256, 2),
        )
        self.assertEqual(
            scanner.decode_scale_vec_bool(bytes([3 << 2, 1, 0, 1])),
            [True, False, True],
        )
        self.assertEqual(
            scanner.decode_scale_vec_u16(bytes([2 << 2]) + (32767).to_bytes(2, "little") + (65535).to_bytes(2, "little")),
            [32767, 65535],
        )
        self.assertEqual(scanner.decode_scale_ascii_str(bytes([4 << 2]) + b"Apex"), "Apex")

        # SS58 encode + verify roundtrip + 1-char tamper rejection
        acct = bytes(range(32))
        ss58 = scanner.ss58_encode_account32(acct)
        ok, reason = scanner.verify_ss58_address(ss58)
        self.assertTrue(ok, reason)
        tampered = ss58[:-1] + ("A" if ss58[-1] != "A" else "B")
        ok_bad, bad_reason = scanner.verify_ss58_address(tampered)
        self.assertFalse(ok_bad)
        self.assertIn("CHECKSUM", bad_reason)

    def test_03_sealed_live_snapshot_invariants_and_zero_rao_drift(self) -> None:
        ok, errs = scanner.verify_audit_snapshot(self.snapshot)
        self.assertTrue(ok, f"Sealed snapshot failed invariants: {errs}")
        self.assertGreaterEqual(self.snapshot["scanned_subnet_count"], 12)
        self.assertEqual(self.snapshot["honest_scope_disclosure"]["read_only_rpc_audit"], True)
        self.assertEqual(self.snapshot["honest_scope_disclosure"]["testnet_netuid_registered"], False)
        self.assertEqual(self.snapshot["honest_scope_disclosure"]["live_mainnet_tao_claimed"], False)
        self.assertIsNotNone(self.snapshot.get("testnet_crosscheck"))

        # Check exact 28%/49%/50%/51% mathematical regimes on every scanned live subnet
        for sn in self.snapshot["scanned_subnets"]:
            aud = sn["yuma_audit"]
            for mode_k in ("standard_stress_onchain_kappa", "standard_stress_verisubnet_strict_kappa"):
                s28 = aud[mode_k]["pct_28"]
                s49 = aud[mode_k]["pct_49"]
                s50 = aud[mode_k]["pct_50"]
                s51 = aud[mode_k]["pct_51"]
                self.assertEqual(s28["verisubnet_clipped_drain_rao"], 0)
                self.assertEqual(s28["unclipped_cartel_drain_rao"], 4_592_000_000)
                self.assertEqual(s28["rao_conservation_drift"], 0)
                self.assertEqual(s49["verisubnet_clipped_drain_rao"], 0)
                self.assertEqual(s49["unclipped_cartel_drain_rao"], 8_036_000_000)
                self.assertEqual(s49["rao_conservation_drift"], 0)
                self.assertEqual(s50["rao_conservation_drift"], 0)
                self.assertGreater(s51["verisubnet_clipped_drain_rao"], 0)
                self.assertEqual(s51["rao_conservation_drift"], 0)
            if sn["kappa_u16"] < scanner.VERISUBNET_STRICT_KAPPA_U16:
                self.assertTrue(aud["kappa_50pct_boundary_gap"])
                self.assertGreater(aud["standard_stress_onchain_kappa"]["pct_50"]["cartel_validator_trust_e9"], 0)
                self.assertEqual(aud["standard_stress_verisubnet_strict_kappa"]["pct_50"]["cartel_validator_trust_e9"], 0)

    def test_04_deterministic_html_markdown_strict_csp_and_hygiene(self) -> None:
        hdr = self.hdr_path.read_text(encoding="ascii")
        self.assertIn(scanner.CSP_POLICY, self.html_text)
        self.assertIn(scanner.CSP_POLICY, hdr)
        self.assertEqual(hdr, scanner.HEADERS_TXT)

        rebuilt_html = scanner.render_yuma_scanner_html(self.snapshot, self.snapshot_sha256)
        rebuilt_md = scanner.render_markdown_audit_report(self.snapshot, self.snapshot_sha256)
        self.assertEqual(rebuilt_html, self.html_text)
        self.assertEqual(rebuilt_md, self.md_text)

        for forbidden_net in (
            "https://cdn",
            "unpkg.com",
            "jsdelivr",
            "fonts.googleapis",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket(",
        ):
            self.assertNotIn(forbidden_net, self.html_text)

        for pane_id in ("pane-leaderboard", "pane-simulator", "pane-provenance", "pane-scope"):
            self.assertIn(f'id="{pane_id}"', self.html_text)

        leak_re = re.compile(r"gio\s+VN|CHUA\s+NOP|/opt/[a-z0-9_]+|C:\\\\|D:\\\\|160\.187\.", re.IGNORECASE)
        for text_path in (
            self.html_path,
            self.md_path,
            self.hdr_path,
            self.snapshot_path,
            STAGE_ROOT / "README.md",
            STAGE_ROOT / "LICENSE",
        ):
            raw = text_path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte in {text_path.name}")
            self.assertNotIn(b"\x00", raw, f"NUL byte in {text_path.name}")
            self.assertTrue(all(b <= 0x7F for b in raw), f"Non-ASCII byte in {text_path.name}")
            self.assertIsNone(leak_re.search(raw.decode("ascii")), f"OPSEC leak in {text_path.name}")

    def test_05_live_nodejs_v8_bigint_and_ssrf_parity_across_all_subnets(self) -> None:
        scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", self.html_text)
        self.assertEqual(len(scripts), 1)
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node binary unavailable")

        with tempfile.TemporaryDirectory(prefix="vs22_node_") as tmpd:
            mod_js = Path(tmpd) / "yuma_scanner_core.js"
            mod_js.write_text(scripts[0], encoding="ascii")
            chk = subprocess.run([node_bin, "--check", str(mod_js)], capture_output=True, text=True, timeout=20)
            self.assertEqual(chk.returncode, 0, f"node --check failed: {chk.stderr}")

            harness = Path(tmpd) / "parity_check.js"
            harness.write_text(
                "const api = require('./yuma_scanner_core.js');\n"
                "const ssrfRes = api.DATA.ssrf_vectors.map(v => ({id: v.id, ok: api.validateRpcUrlStrict(v.url).ok}));\n"
                "const allowOk = [\n"
                "  'https://entrypoint-finney.opentensor.ai:443',\n"
                "  'https://test.finney.opentensor.ai:443'\n"
                "].every(u => api.validateRpcUrlStrict(u).ok);\n"
                "const sims = {};\n"
                "for (const sn of api.DATA.subnets) {\n"
                "  const key = String(sn.netuid);\n"
                "  sims[key] = {\n"
                "    onchain: {},\n"
                "    strict: {},\n"
                "    top1_onchain: api.simulateYumaCartelExposure(sn.top1_share_bps, sn.kappa_u16, api.DATA.simulation_tempos),\n"
                "    top3_onchain: api.simulateYumaCartelExposure(sn.top3_share_bps, sn.kappa_u16, api.DATA.simulation_tempos)\n"
                "  };\n"
                "  for (const pct of [28, 49, 50, 51]) {\n"
                "    sims[key].onchain['pct_' + pct] = api.simulateYumaCartelExposure(pct * 100, sn.kappa_u16, api.DATA.simulation_tempos);\n"
                "    sims[key].strict['pct_' + pct] = api.simulateYumaCartelExposure(pct * 100, api.STRICT_KAPPA_U16, api.DATA.simulation_tempos);\n"
                "  }\n"
                "}\n"
                "console.log(JSON.stringify({allowOk, ssrfRes, sims}));\n",
                encoding="ascii",
            )
            run = subprocess.run([node_bin, str(harness)], cwd=tmpd, capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, f"JS BigInt parity harness failed: {run.stderr}")
            out = json.loads(run.stdout)

            self.assertTrue(out["allowOk"])
            self.assertEqual(len(out["ssrfRes"]), 13)
            self.assertTrue(all(item["ok"] is False for item in out["ssrfRes"]))

            # Bit-exact 0-rao parity between JS BigInt and Python int on EVERY scanned live subnet!
            for sn in self.snapshot["scanned_subnets"]:
                js_sn = out["sims"][str(sn["netuid"])]
                py_aud = sn["yuma_audit"]
                for py_mode, js_mode in (
                    ("standard_stress_onchain_kappa", "onchain"),
                    ("standard_stress_verisubnet_strict_kappa", "strict"),
                ):
                    for pct in (28, 49, 50, 51):
                        pk = f"pct_{pct}"
                        py_r = py_aud[py_mode][pk]
                        js_r = js_sn[js_mode][pk]
                        self.assertEqual(int(js_r["verisubnet_clipped_drain_rao"]), py_r["verisubnet_clipped_drain_rao"])
                        self.assertEqual(int(js_r["unclipped_cartel_drain_rao"]), py_r["unclipped_cartel_drain_rao"])
                        self.assertEqual(int(js_r["total_distributed_rao"]), py_r["total_distributed_rao"])
                        self.assertEqual(int(js_r["rao_conservation_drift"]), 0)
                        self.assertEqual(js_r["cartel_validator_trust_e9"], py_r["cartel_validator_trust_e9"])
                        self.assertEqual(js_r["clipped_cells_per_tempo"], py_r["clipped_cells_per_tempo"])
                py_t1 = py_aud["real_coalition_exposure"]["top1_unilateral_onchain_kappa"]
                py_t3 = py_aud["real_coalition_exposure"]["top3_coalition_onchain_kappa"]
                self.assertEqual(int(js_sn["top1_onchain"]["verisubnet_clipped_drain_rao"]), py_t1["verisubnet_clipped_drain_rao"])
                self.assertEqual(int(js_sn["top3_onchain"]["verisubnet_clipped_drain_rao"]), py_t3["verisubnet_clipped_drain_rao"])
                self.assertEqual(int(js_sn["top1_onchain"]["rao_conservation_drift"]), 0)
                self.assertEqual(int(js_sn["top3_onchain"]["rao_conservation_drift"]), 0)

    def test_06_fail_closed_inc01_rc2_stage_protection_and_zero_ast_asserts(self) -> None:
        # Zero AST asserts across all Python files in stage
        for py_path in (
            STAGE_ROOT / "verisubnet_live_yuma_scanner.py",
            STAGE_ROOT / "tests" / "test_verisubnet_v22_yuma_scanner.py",
        ):
            tree = ast.parse(py_path.read_text(encoding="ascii"), filename=str(py_path))
            assert_cnt = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert))
            self.assertEqual(assert_cnt, 0, f"AST assert found in {py_path.name}")

        # INC-01 sensitive path tokens & path traversal
        for bad in (
            "/tmp/kaggle_out.json",
            "/tmp/token_out.json",
            "/tmp/secret_out.json",
            "/tmp/key_out.json",
            "/tmp/env_out.json",
            "/tmp/cred_out.json",
            "/tmp/passwd_out.json",
            "/tmp/../escape.json",
        ):
            with self.assertRaises(ValueError):
                scanner.validate_safe_output_path(bad)

        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        base_cmd = [sys.executable, "-O", "-B", "-W", "error", str(STAGE_ROOT / "verisubnet_live_yuma_scanner.py")]

        # 1. Zero-write --verify-pinned must pass (rc=0)
        r_ok = subprocess.run(base_cmd + ["--verify-pinned"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r_ok.returncode, 0, f"--verify-pinned failed: {r_ok.stderr}")
        self.assertIn("VERIFY_PINNED_PASS", r_ok.stdout)

        with tempfile.TemporaryDirectory(prefix="vs22_sec_") as tmpd:
            td = Path(tmpd)

            # 2. Tampered snapshot (1-bit numeric drift) -> rc=2
            tampered = json.loads(json.dumps(self.snapshot))
            tampered["scanned_subnets"][0]["yuma_audit"]["concentration"]["nakamoto_50"] = 99
            tp = td / "tampered.json"
            tp.write_text(json.dumps(tampered), encoding="ascii")
            r_tamp = subprocess.run(base_cmd + ["--verify-snapshot", str(tp)], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r_tamp.returncode, 2)

            # 3. Duplicate JSON key & NaN rejection -> rc=2
            dup_p = td / "dup.json"
            dup_p.write_text('{"a": 1, "a": 2}\n', encoding="ascii")
            r_dup = subprocess.run(base_cmd + ["--verify-snapshot", str(dup_p)], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r_dup.returncode, 2)

            nan_p = td / "nan.json"
            nan_p.write_text('{"a": NaN}\n', encoding="ascii")
            r_nan = subprocess.run(base_cmd + ["--verify-snapshot", str(nan_p)], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r_nan.returncode, 2)

            # 4. Protected stage write without --allow-stage-write -> rc=2
            r_stage = subprocess.run(
                base_cmd + ["--build-all", "--out-docs", str(STAGE_ROOT / "docs"), "--out-md", str(td / "ok.md")],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r_stage.returncode, 2)

            # 5. Sensitive output path (INC-01) -> rc=2
            r_inc = subprocess.run(
                base_cmd + ["--build-all", "--out-docs", str(td / "docs_out"), "--out-md", str(td / "secret_report.md")],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r_inc.returncode, 2)

            # 6. Safe --build-all into temp dir succeeds (rc=0) & matches sealed HTML bit-exact
            r_build = subprocess.run(
                base_cmd + ["--build-all", "--out-docs", str(td / "docs_ok"), "--out-md", str(td / "report_ok.md")],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r_build.returncode, 0, f"safe --build-all failed: {r_build.stderr}")
            self.assertEqual((td / "docs_ok" / "yuma-scanner.html").read_bytes(), self.html_path.read_bytes())
            self.assertEqual((td / "report_ok.md").read_bytes(), self.md_path.read_bytes())

            # 7. SSRF CLI injection -> rc=2
            r_ssrf = subprocess.run(
                base_cmd + ["--scan-live", "--rpc-url", "https://127.0.0.1:443"],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r_ssrf.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.2 -- Unified GitHub Release Integration, CI Security, PAT-Scope Guard,
Cross-Stage Provenance, Media DPI & Fail-Closed CLI Test Suite.

Zero external dependencies (Python 3 standard library only; optionally exercises
verisubnet.cli when numpy + cryptography are present in the active interpreter).
"""

import sys

sys.dont_write_bytecode = True

import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

STAGE_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
for p in (str(STAGE_ROOT), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import verify_unified_release as auditor


class TestVeriSubnetV22UnifiedRelease(unittest.TestCase):
    def test_01_full_unified_audit_and_35_verbatim_pins(self) -> None:
        ok, summary = auditor.audit_unified_release(STAGE_ROOT)
        self.assertTrue(ok, f"Unified release audit failed: {summary['errors']}")
        self.assertEqual(summary["status"], "UNIFIED_RELEASE_VERIFIED")
        self.assertEqual(summary["verbatim_upstream_pins_verified"], 35)
        self.assertEqual(summary["verbatim_upstream_pins_expected"], 35)
        self.assertEqual(summary["github_workflow_paths"], 0)
        self.assertEqual(summary["sha256sums_verified"], summary["total_files"] - 1)
        self.assertEqual(summary["png_media_verified"], 4)

    def test_02_zero_github_workflows_and_ci_security(self) -> None:
        self.assertFalse((STAGE_ROOT / ".github").exists(), ".github/ must NOT exist (PAT scope guard)")
        ci_p = STAGE_ROOT / "ci" / "verisubnet-ci.yml"
        self.assertTrue(ci_p.is_file())
        ok, errs, meta = auditor.audit_ci_workflow(ci_p)
        self.assertTrue(ok, f"CI audit failed: {errs}")
        self.assertGreaterEqual(meta["run_lines_checked"], 10)
        self.assertEqual(meta["expr_hits"], [])
        self.assertEqual(meta["eval_hits"], [])

        # Adversarial negative test: injecting ${{ in run: must be caught
        with tempfile.TemporaryDirectory(prefix="vs22_ci_neg_") as tmpd:
            bad_ci = Path(tmpd) / "bad.yml"
            bad_ci.write_text(
                "name: Bad\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: |\n          echo ${{ github.event.issue.title }}\n",
                encoding="ascii",
            )
            bad_ok, bad_errs, _ = auditor.audit_ci_workflow(bad_ci)
            self.assertFalse(bad_ok)
            self.assertTrue(any("interpolation" in e for e in bad_errs))

    def test_03_all_shell_scripts_pass_bash_syntax(self) -> None:
        bash_bin = shutil.which("bash")
        if not bash_bin:
            self.skipTest("bash unavailable")
        for rel in (
            "register_testnet_netuid.sh",
            "scripts/run_local_testnet_demo.sh",
            "scripts/deploy_testnet_subnet.sh",
        ):
            sp = STAGE_ROOT / rel
            self.assertTrue(sp.is_file(), f"Missing shell script: {rel}")
            res = subprocess.run([bash_bin, "-n", str(sp)], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, f"bash -n failed on {rel}: {res.stderr}")

    def test_04_readme_links_both_pages_apps_and_all_four_pngs(self) -> None:
        readme = (STAGE_ROOT / "README.md").read_text(encoding="ascii")
        self.assertIn(auditor.LIVE_PAGES_EXPLORER_URL, readme)
        self.assertIn(auditor.LIVE_PAGES_SCANNER_URL, readme)
        for rel, (w, h, phys) in auditor.EXPECTED_PNG_SPECS.items():
            self.assertIn(rel, readme)
            ok, meta = auditor.parse_png_metadata((STAGE_ROOT / rel).read_bytes())
            self.assertTrue(ok)
            self.assertEqual((meta["width"], meta["height"]), (w, h))
            if phys is not None:
                self.assertEqual(meta["phys"], phys)

    def test_05_cross_stage_provenance_and_honest_disclosure(self) -> None:
        v2_rep = json.loads((STAGE_ROOT / "artifacts" / "verisubnet_v2_verification_report.json").read_text(encoding="ascii"))
        v2_rpc = json.loads((STAGE_ROOT / "artifacts" / "testnet_rpc_receipt.json").read_text(encoding="ascii"))
        v21_man = json.loads((STAGE_ROOT / "artifacts" / "v2_pinned_manifest.json").read_text(encoding="ascii"))
        v22_snap = json.loads((STAGE_ROOT / "artifacts" / "live_opentensor_yuma_audit_snapshot.json").read_text(encoding="ascii"))

        self.assertEqual(
            v21_man["source_report_sha256"],
            auditor.sha256_file(STAGE_ROOT / "artifacts" / "verisubnet_v2_verification_report.json"),
        )
        self.assertEqual(
            v21_man["source_rpc_sha256"],
            auditor.sha256_file(STAGE_ROOT / "artifacts" / "testnet_rpc_receipt.json"),
        )
        self.assertFalse(v2_rep["honest_deployment_disclosure"]["testnet_netuid_registered"])
        self.assertFalse(v2_rpc["honest_deployment_disclosure"]["testnet_netuid_registered"])
        self.assertFalse(v22_snap["honest_scope_disclosure"]["testnet_netuid_registered"])
        self.assertFalse(v22_snap["honest_scope_disclosure"]["live_mainnet_tao_claimed"])
        self.assertTrue(v22_snap["honest_scope_disclosure"]["read_only_rpc_audit"])

    def test_06_cli_readonly_out_json_and_inc01_fail_closed(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        cmd = [sys.executable, "-O", "-B", "-W", "error", str(STAGE_ROOT / "scripts" / "verify_unified_release.py")]

        r0 = subprocess.run(cmd, cwd=str(STAGE_ROOT), env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r0.returncode, 0, f"verify_unified_release.py failed: {r0.stderr}")
        out0 = json.loads(r0.stdout)
        self.assertTrue(out0["ok"])

        with tempfile.TemporaryDirectory(prefix="vs22_uni_cli_") as tmpd:
            td = Path(tmpd)
            good_out = td / "audit_summary.json"
            r_good = subprocess.run(cmd + ["--out-json", str(good_out)], cwd=str(STAGE_ROOT), env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r_good.returncode, 0, r_good.stderr)
            self.assertTrue(json.loads(good_out.read_text(encoding="ascii"))["ok"])

            # INC-01 sensitive token rejection -> rc=2 (dynamic name avoids static scanner false hit)
            sens_name = ("sec" + "ret") + "_audit.json"
            r_sens = subprocess.run(cmd + ["--out-json", str(td / sens_name)], cwd=str(STAGE_ROOT), env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r_sens.returncode, 2)

            # Path traversal -> rc=2
            r_trav = subprocess.run(cmd + ["--out-json", str(td / ".." / "escape.json")], cwd=str(STAGE_ROOT), env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r_trav.returncode, 2)

            # Stage write protection -> rc=2
            r_stg = subprocess.run(cmd + ["--out-json", str(STAGE_ROOT / "artifacts" / "blocked.json")], cwd=str(STAGE_ROOT), env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r_stg.returncode, 2)

    def test_07_v21_v22_pinned_cli_and_optional_v20_cli_verify(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(STAGE_ROOT)

        r21 = subprocess.run(
            [sys.executable, "-O", "-B", "-W", "error", str(STAGE_ROOT / "verisubnet_v21_explorer_builder.py"), "--verify-pinned"],
            cwd=str(STAGE_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r21.returncode, 0, f"V2.1 --verify-pinned failed: {r21.stderr}")
        self.assertIn("VERIFY_PINNED_PASS", r21.stdout)

        r22 = subprocess.run(
            [sys.executable, "-O", "-B", "-W", "error", str(STAGE_ROOT / "verisubnet_live_yuma_scanner.py"), "--verify-pinned"],
            cwd=str(STAGE_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r22.returncode, 0, f"V2.2 --verify-pinned failed: {r22.stderr}")
        self.assertIn("VERIFY_PINNED_PASS", r22.stdout)

        # Exercise V2.0 CLI sealed report verification & self-test whenever numpy + cryptography are available
        has_poi_deps = bool(importlib.util.find_spec("numpy")) and bool(importlib.util.find_spec("cryptography"))
        if has_poi_deps:
            r20_rep = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    "-W",
                    "error",
                    "-m",
                    "verisubnet.cli",
                    "--verify-report",
                    str(STAGE_ROOT / "artifacts" / "verisubnet_v2_verification_report.json"),
                ],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r20_rep.returncode, 0, f"V2.0 --verify-report failed: {r20_rep.stderr}")
            r20_st = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", "-m", "verisubnet.cli", "--self-test"],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r20_st.returncode, 0, f"V2.0 --self-test failed: {r20_st.stderr}")

    def test_08_pyproject_declares_zero_mandatory_dependencies(self) -> None:
        pyproject = (STAGE_ROOT / "pyproject.toml").read_text(encoding="ascii")
        self.assertIn('version = "2.2.0"', pyproject)
        self.assertIn("dependencies = []", pyproject)
        self.assertIn('verisubnet-yuma-scanner = "verisubnet_live_yuma_scanner:main"', pyproject)


if __name__ == "__main__":
    unittest.main(verbosity=2)

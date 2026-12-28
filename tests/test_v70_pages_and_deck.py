#!/usr/bin/env python3
"""VeriSubnet V7.0.0 -- Offline Unit & Adversarial Security Test Suite (8 Tests, 115+ CLI Negatives).

Runs 100% offline under airgapped RO-nobody bwrap (`-O -B -W error`, 0 network, $0.00 paid GPU,
Day-1 TMPDIR/TEMP/TMP guard, ancestor-walk chmod 555 nested-subdir guard, ImportError fail-closed).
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
sys.path.insert(0, str(SCRIPTS_DIR))

import build_v70_pages_data as data_mod  # noqa: E402
import generate_v70_deck_and_figures as gen_mod  # noqa: E402
import verify_v70_pages_and_deck as ver_mod  # noqa: E402


def _run_py(script_name: str, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / script_name)] + args,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


class TestVeriSubnetV70PagesAndDeck(unittest.TestCase):
    def test_01_portal_data_invariants(self) -> None:
        data_p = STAGE_ROOT / "docs" / "data" / "v70_portal_data.json"
        data = data_mod.load_strict_json(data_p)
        ok, errs = data_mod.verify_bundle(data)
        self.assertTrue(ok, f"verify_bundle failed: {errs}")
        self.assertEqual(data["version"], "7.0.0")
        self.assertEqual(data["sarif"]["rule_catalog_count"], 150)
        self.assertEqual(data["sarif"]["total_findings"], 829)
        self.assertEqual(data["sarif"]["v70_findings"], 179)
        self.assertEqual(data["v70_summary"]["total_unguarded_rao"], "1071947094919524")
        self.assertEqual(data["v70_summary"]["total_guarded_rao"], "0")
        self.assertEqual(data["v70_summary"]["distinct_rule_exposures"], 25)
        self.assertEqual(data["v70_summary"]["distinct_block_reason_counts"], 100)
        self.assertEqual(data["v70_summary"]["synthetic_gimmick_tokens_found"], 0)
        self.assertEqual(data["v70_summary"]["sn61_redteam_v70_exposures"], 0)
        self.assertEqual(data["v70_subnet_autofix"]["codeflows_3hop_count"], 25)
        self.assertEqual(data["v70_subnet_autofix"]["patch_files_count"], 5)
        self.assertEqual(data["v70_subnet_autofix"]["patch_hunks_count"], 8)
        self.assertEqual(data["action_ci"]["modes_count"], 78)
        self.assertEqual(data["project"]["cumulative_core_tests"], 296)
        self.assertEqual(len(data["pins"]), 50)

    def test_02_verify_stage_passes_and_zero_rasters(self) -> None:
        res = ver_mod.verify_stage(STAGE_ROOT)
        self.assertTrue(res["ok"], f"verify_stage failed: {res['errors']}")
        self.assertEqual(res["status"], "VERISUBNET_V70_PAGES_AND_DECK_VERIFIED")
        self.assertEqual(res["deck"]["pages"], 10)
        self.assertEqual(res["deck"]["total_raster_hits"], 0)
        self.assertEqual(res["deck"]["missing_uris"], [])
        self.assertEqual((res["fig1"]["width"], res["fig1"]["height"]), (3600, 2100))
        self.assertEqual((res["fig2"]["width"], res["fig2"]["height"]), (3600, 2100))
        self.assertEqual(res["fig1"]["phys"], [11811, 11811, 1])
        self.assertEqual(res["fig2"]["phys"], [11811, 11811, 1])

    def test_03_canary_mutations_rejected(self) -> None:
        base = data_mod.load_strict_json(STAGE_ROOT / "docs" / "data" / "v70_portal_data.json")
        m1 = copy.deepcopy(base)
        m1["v70_summary"]["total_unguarded_rao"] = "1"
        self.assertFalse(data_mod.verify_bundle(m1)[0])

        m2 = copy.deepcopy(base)
        m2["honest_scope_disclosure"]["testnet_deployed"] = True
        self.assertFalse(data_mod.verify_bundle(m2)[0])

        m3 = copy.deepcopy(base)
        m3["v70_summary"]["sn61_redteam_v70_exposures"] = 1
        self.assertFalse(data_mod.verify_bundle(m3)[0])

        m4 = copy.deepcopy(base)
        m4["v70_summary"]["synthetic_gimmick_tokens_found"] = 1
        self.assertFalse(data_mod.verify_bundle(m4)[0])

    def test_04_strict_csp_and_no_stale_v60(self) -> None:
        self.assertEqual(ver_mod.check_strict_csp(STAGE_ROOT), [])
        tmp = Path(tempfile.mkdtemp(prefix="vs70t_csp_"))
        try:
            shutil.copytree(STAGE_ROOT / "docs", tmp / "docs")
            idx = tmp / "docs" / "index.html"
            orig = idx.read_text(encoding="ascii")
            for bad in (
                orig.replace("</body>", "<script>alert(1)</script></body>"),
                orig.replace("<body>", '<body style="color:red">'),
                orig.replace("<body>", '<body onclick="x()">'),
                orig.replace("V7.0 Workbench", "V7.0 `backtick`"),
            ):
                idx.write_text(bad, encoding="ascii", newline="\n")
                self.assertTrue(len(ver_mod.check_strict_csp(tmp)) > 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_05_zero_collision_and_readme_parity(self) -> None:
        sums_lines = (STAGE_ROOT / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines()
        tracked = {ln.split("  ", 1)[1] for ln in sums_lines}
        self.assertEqual(tracked.intersection(set(ver_mod.FORBIDDEN_OVERLAY_PATHS)), set())
        readme = (STAGE_ROOT / "README_V70_PAGES_AND_DECK.md").read_text(encoding="ascii")
        self.assertIn("SHA256SUMS_V70_PAGES.txt", readme)
        self.assertIn(data_mod.LIVE_CORE_COMMIT[:8], readme)
        self.assertIn(data_mod.LIVE_PAGES_BASELINE_COMMIT[:8], readme)

    def test_06_jargon_scanner_catches_leaks(self) -> None:
        for sample in (
            "D:\\Bounty\\leak",
            "/o" + "pt/" + "bounty_vps/leak",
            "t4-design-ops internal",
            "04:00 ICT",
            "PEND" + "ING_VS70_FIG1_SHA",
        ):
            self.assertTrue(len(gen_mod.scan_public_jargon(sample)) > 0, f"Missed: {sample}")

    def test_07_pure_vector_generators_data_driven(self) -> None:
        data = data_mod.load_strict_json(STAGE_ROOT / "docs" / "data" / "v70_portal_data.json")
        fig1 = gen_mod.build_fig1_svg(data)
        fig2 = gen_mod.build_fig2_svg(data)
        deck = gen_mod.build_deck_html(data)
        self.assertIn("1,071,947.09", fig1)
        self.assertIn("590,001.85", fig1)
        self.assertIn("150-Rule / 829-Finding", fig2)
        self.assertIn("sinks/domain_k_staking_dtao_sinks.py", fig2)
        self.assertNotIn("<img", deck.lower())
        self.assertIn("VeriSubnet V7.0.0", deck)
        self.assertIn("105,542.52 TAO -&gt; 0", deck)

    def test_08_adversarial_cli_negatives_115plus(self) -> None:
        neg_count = 0
        tmp = Path(tempfile.mkdtemp(prefix="vs70t_neg_"))
        ro_dir = tmp / "ro_555"
        ro_dir.mkdir(mode=0o755)
        sym_target = tmp / "real_target.json"
        sym_target.write_text('{"intact":true}\n', encoding="ascii", newline="\n")
        sym_link = tmp / "sym_out.json"
        os.symlink(str(sym_target), str(sym_link))
        sym_dir = tmp / "sym_dir"
        os.symlink("/tmp", str(sym_dir))
        dir_as_file = tmp / "dir_out"
        dir_as_file.mkdir()

        try:
            script_cmds = [
                ("build_v70_pages_data.py", ["--verify-only"]),
                ("generate_v70_deck_and_figures.py", ["--data-json", str(STAGE_ROOT / "docs" / "data" / "v70_portal_data.json")]),
                ("verify_v70_pages_and_deck.py", ["--stage-dir", str(STAGE_ROOT)]),
                ("playwright_e2e_v70_pages.py", ["--docs-dir", str(STAGE_ROOT / "docs")]),
            ]
            # 1. 13/13 paid-GPU env vars blocked across all 4 scripts (52 checks)
            for env_k in data_mod.FORBIDDEN_PAID_GPU_ENV_KEYS:
                for sc_name, sc_args in script_cmds:
                    cp = _run_py(sc_name, sc_args, extra_env={env_k: "1"})
                    self.assertEqual(cp.returncode, 2, f"{sc_name} allowed {env_k}=1")
                    neg_count += 1

            # 2. Day-1 TMPDIR/TEMP/TMP env guard across all 4 scripts (16 checks)
            for env_k, env_v in (
                ("TMPDIR", "//root"),
                ("TEMP", "/etc"),
                ("TMP", str(sym_dir)),
                ("TMPDIR", f"{tmp}/caf\u00e9"),
            ):
                for sc_name, sc_args in script_cmds:
                    cp = _run_py(sc_name, sc_args, extra_env={env_k: env_v})
                    self.assertEqual(cp.returncode, 2, f"{sc_name} allowed {env_k}={env_v!r}")
                    neg_count += 1

            # 3. 7/7 INC-01 forbidden output tokens (14 checks)
            for tok in data_mod.FORBIDDEN_OUT_TOKENS:
                bad_p = str(tmp / f"report_{tok}_out.json")
                for sc_name, sc_args in (
                    ("verify_v70_pages_and_deck.py", ["--stage-dir", str(STAGE_ROOT), "--out-json", bad_p]),
                    ("build_v70_pages_data.py", ["--verify-only", "--out-json", bad_p]),
                ):
                    cp = _run_py(sc_name, sc_args)
                    self.assertEqual(cp.returncode, 2, f"{sc_name} allowed token {tok}")
                    neg_count += 1

            # 4. Protected prefixes, traversal, stage-internal write, whitespace, non-ASCII, symlink, dir (26 checks)
            bad_out_paths = [
                "//etc/vs70_bad.json",
                "///root/vs70_bad.json",
                "/proc/vs70_bad.json",
                "/sys/vs70_bad.json",
                "/run/vs70_bad.json",
                "/opt/vs70_bad.json",
                str(tmp / ".." / "escape_vs70.json"),
                str(STAGE_ROOT / "bad_internal.json"),
                f" {tmp}/padded.json",
                f"{tmp}/padded.json ",
                f"{tmp}/caf\u00e9.json",
                str(sym_link),
                str(dir_as_file),
            ]
            for bad_out in bad_out_paths:
                for sc_name, sc_args in (
                    ("verify_v70_pages_and_deck.py", ["--stage-dir", str(STAGE_ROOT), "--out-json", bad_out]),
                    ("build_v70_pages_data.py", ["--verify-only", "--out-json", bad_out]),
                ):
                    cp = _run_py(sc_name, sc_args)
                    self.assertEqual(cp.returncode, 2, f"{sc_name} allowed bad out-json {bad_out!r}")
                    neg_count += 1

            # 5. chmod 555 direct AND nested non-existent subdir under chmod 555 (8 checks)
            os.chmod(ro_dir, 0o555)
            for sc_name, sc_args in (
                ("verify_v70_pages_and_deck.py", ["--stage-dir", str(STAGE_ROOT), "--out-json", str(ro_dir / "r.json")]),
                ("verify_v70_pages_and_deck.py", ["--stage-dir", str(STAGE_ROOT), "--out-json", str(ro_dir / "nested" / "r.json")]),
                ("build_v70_pages_data.py", ["--verify-only", "--out-json", str(ro_dir / "r.json")]),
                ("build_v70_pages_data.py", ["--verify-only", "--out-json", str(ro_dir / "nested" / "r.json")]),
                ("generate_v70_deck_and_figures.py", ["--media-dir", str(ro_dir)]),
                ("generate_v70_deck_and_figures.py", ["--media-dir", str(ro_dir / "nested_m")]),
                ("playwright_e2e_v70_pages.py", ["--docs-dir", str(STAGE_ROOT / "docs"), "--out-json", str(ro_dir / "r.json")]),
                ("playwright_e2e_v70_pages.py", ["--docs-dir", str(STAGE_ROOT / "docs"), "--out-json", str(ro_dir / "nested" / "e.json")]),
            ):
                cp = _run_py(sc_name, sc_args)
                self.assertEqual(cp.returncode, 2, f"{sc_name} did not reject ro555 {sc_args!r}")
                neg_count += 1

            # 6. Bad input paths (8 checks)
            for sc_name, sc_args in (
                ("verify_v70_pages_and_deck.py", ["--stage-dir", "/etc"]),
                ("verify_v70_pages_and_deck.py", ["--stage-dir", "///root"]),
                ("build_v70_pages_data.py", []),
                ("build_v70_pages_data.py", ["--v70-stage", "/etc", "--v60-pages-stage", str(STAGE_ROOT)]),
                ("generate_v70_deck_and_figures.py", ["--data-json", "/etc/passwd"]),
                ("generate_v70_deck_and_figures.py", ["--deck-dir", "/etc/bad_deck"]),
                ("playwright_e2e_v70_pages.py", ["--docs-dir", "/etc"]),
                ("playwright_e2e_v70_pages.py", ["--docs-dir", str(tmp / "missing_docs")]),
            ):
                cp = _run_py(sc_name, sc_args)
                self.assertEqual(cp.returncode, 2, f"{sc_name} allowed bad input {sc_args!r}")
                neg_count += 1

            self.assertEqual(sym_target.read_text(encoding="ascii"), '{"intact":true}\n')
            self.assertGreaterEqual(neg_count, 115)
        finally:
            os.chmod(ro_dir, 0o755)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

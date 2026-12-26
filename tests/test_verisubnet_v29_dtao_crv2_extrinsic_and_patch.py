#!/usr/bin/env python3
"""Comprehensive offline verification suite for VeriSubnet V2.9.

Covers:
1. Deterministic dTAO AMM pool/slippage & TWAP replay parity + 1-rao tamper rejection.
2. Commit-Reveal v2 (CRv2) weak-salt cracking, early-reveal rejection, cross-subnet
   blake2b-256 domain separation, and lag-1..2 copycat detection with 0 honest FP.
3. Subtensor signed extrinsic replay audit (64 envelopes: 16 valid + 48 replays blocked).
4. Strict 18-rule Finney Mainnet OASIS SARIF 2.1.0 generation, parity & tamper rejection.
5. Static Bittensor subnet --scan-dir + machine-applicable results[].fixes[] +
   deterministic --emit-patch verified via real GNU `patch --dry-run -p1` & `patch -p1`
   (4 -> 0 findings, py_compile PASS) and 0 FP on hardened fixture.
6. Composite `action.yml` V2.9 positive E2E (`full-v29`, `v29`, `crv2`, `patch`) +
   20 live adversarial bash negatives (`rc=2`, 0 command injection, symlink intact).
7. Exhaustive 7/7 restricted output tokens, 6/6 paid-GPU env locks, traversal, symlinks,
   protected dirs, stage-root write lock & duplicate flags across BOTH V2.9 CLIs.
8. 22/22 verbatim upstream V2.6/V2.7/V2.8 file pins & zero overlay collisions.
9. Pure stdlib AST/ASCII/LF/OPSEC hygiene, 18/18 README rule anchors & companion links,
   and 100% SHA256SUMS.txt manifest verification.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Tuple

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = STAGE_ROOT / "tools"
BENCH_DIR = STAGE_ROOT / "benchmarks"
FIXTURES_DIR = STAGE_ROOT / "fixtures" / "v29_bittensor_subnet"
VULN_FIXTURE = FIXTURES_DIR / "vulnerable_subnet_dtao_crv2"
SAFE_FIXTURE = FIXTURES_DIR / "safe_subnet_dtao_crv2"
ACTION_YML = STAGE_ROOT / "action.yml"
README_V29 = STAGE_ROOT / "README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md"
SHA256SUMS_FILE = STAGE_ROOT / "SHA256SUMS.txt"

COMMITTED_T1_SNAP = BENCH_DIR / "finney_block_9803883_live_snapshot.json"
COMMITTED_V28_DELTA = BENCH_DIR / "verisubnet_v28_finney_delta_mev_report.json"
COMMITTED_V29_REPORT = BENCH_DIR / "verisubnet_v29_dtao_crv2_extrinsic_report.json"
COMMITTED_V29_FINNEY_SARIF = BENCH_DIR / "verisubnet_v29_finney_18rule_code_scanning.sarif.json"
COMMITTED_V29_AUTOFIX_SARIF = BENCH_DIR / "verisubnet_v29_subnet_autofix_18rule.sarif.json"
COMMITTED_V29_PATCH = BENCH_DIR / "verisubnet_v29_subnet_autofix.patch"

PINNED_V29_CORE_SHA256 = "916b6c7485cd866d7f4fdd38ca642468d7070b2b7d6f96156e737990d9dae23c"
PINNED_V29_FINNEY_SARIF_SHA256 = "a1b21772fc71a88519a7b8ee0aa24407dcb5b48e6f36a033f3668890c4983409"
PINNED_V29_AUTOFIX_SARIF_SHA256 = "c619b1f0df964ff977ca3ad2346bf1974c2133a5a88331a3e3f65ec63436b4b7"
PINNED_V29_PATCH_SHA256 = "6d2f40466f20c508d2541f8d99de58fd1f0c114efc8d9368cc11b53489778ec2"

# Exact 22/22 verbatim upstream V2.6 + V2.7 + V2.8 files preserved bit-for-bit
VERBATIM_UPSTREAM_22_PINS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "README_V26_STRESS_AND_CI.md": "5521b83bb6cb8578fa750cfae1ba4bbd58c656725abbccf4d0e14197f16a58b7",
    "README_V27_DTAO_CRV3_AND_CI.md": "d7254c6615185de8a541d6bf65456d0d1180c34f7fdbd6692f9f4def1128e80c",
    "README_V28_FINNEY_DELTA_MEV_AND_CI.md": "74e988907ff6a3c3f43a6f37956b9f183dc80d7242ff51b8f9848f7f2178490f",
    "benchmarks/finney_block_9803883_live_snapshot.json": "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972",
    "benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json": "c8cd70d9cf71675619eb347493e062e71200c44290c7a3996a130f21de70fa89",
    "benchmarks/verisubnet_v26_finney_code_scanning.sarif.json": "b716168087533ae55921dde7429d82721f2f3293ce9c1b658c13d188c3b64fdb",
    "benchmarks/verisubnet_v27_crv3_collusion_report.json": "13b15307d38b03d8dc5c4a55f0e43975f9e799f2541a74c30024addb737e191a",
    "benchmarks/verisubnet_v27_dtao_amm_audit_report.json": "751a2052c873da1b819603dd22dc18a7161e838c07639757da794bfdef4b2c7a",
    "benchmarks/verisubnet_v27_finney_12rule_code_scanning.sarif.json": "2b2bf3c9b59c091452808273786a9d0819f78247c661096ee2a876b50a35e5ea",
    "benchmarks/verisubnet_v28_finney_14rule_code_scanning.sarif.json": "0ab7e7cb6eb09b42acd7da1fb09e2860912d7bae66bdda57bf54e7f66f490187",
    "benchmarks/verisubnet_v28_finney_delta_mev_report.json": "49f7e5fce23b8a75333a2719386e9d5f45a6bcd997f3420f7119cb36a45cf877",
    "tests/test_verisubnet_v26_stress_and_sarif.py": "9281c439c30c7f0d27f0b3fbd560c1335aa79bdc4b63eacbe3f0015fca647350",
    "tests/test_verisubnet_v27_dtao_crv3_and_sarif.py": "aa40ca9c6abbd29ef89e3ec795c04ca6c9251de6bb9d999002822e21f42399ef",
    "tests/test_verisubnet_v28_finney_delta_mev_and_sarif.py": "e2666af0a36c721113deed1c93024f3f337623aa442ee40ead49584ffc14871e",
    "tools/verisubnet_v26_adversarial_stress_bench.py": "45ea5e5b916900781970ab0b163c643417bcc438c0a8d4b0d2df3b9879340cac",
    "tools/verisubnet_v26_sarif_exporter.py": "e5610f33f535dd6e33e4b5a2dd44311e0bd433728d49add62d4fa18b414873d4",
    "tools/verisubnet_v27_crv3_collusion_detector.py": "7ef89d2ba3cdd13116281a2595fe59dd16aafad8f461a8167659a19747362a43",
    "tools/verisubnet_v27_dtao_amm_auditor.py": "79038edee43afddbe0b42c937c43b6a537eacb4f7fb5fc6901971bc8dabc4988",
    "tools/verisubnet_v27_sarif_exporter.py": "5181545131a5a6c5cbe5e24bbab41485dd3236993aaadf8a9e06a3f257662640",
    "tools/verisubnet_v28_finney_delta_and_mev_replay.py": "24af5e0bfdef335bd14087c0693e388a83d828ac25cde475559765b890723f6e",
    "tools/verisubnet_v28_sarif_exporter.py": "68570f050db8ded984eb5cf75a1e8f3827bf612f21f0876d2fcde49ce40f45a9",
}


def _load_tool(mod_name: str, file_name: str) -> Any:
    path = TOOLS_DIR / file_name
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


v29_mod = _load_tool("verisubnet_v29_auditor_mod", "verisubnet_v29_dtao_crv2_extrinsic_auditor.py")
sarif29_mod = _load_tool("verisubnet_v29_sarif_mod", "verisubnet_v29_sarif_and_patch_exporter.py")


def _extract_action_bash_script(action_yml_path: pathlib.Path) -> str:
    lines = action_yml_path.read_text(encoding="ascii").splitlines()
    start_idx = None
    for idx, ln in enumerate(lines):
        if ln.strip() == "run: |":
            start_idx = idx + 1
            break
    if start_idx is None:
        raise RuntimeError("run: | block not found in action.yml")
    body: List[str] = []
    for ln in lines[start_idx:]:
        if ln == "":
            body.append("")
        elif ln.startswith("        "):
            body.append(ln[8:])
        else:
            break
    return "\n".join(body) + "\n"


def _call_main(mod: Any, argv: List[str]) -> Tuple[int, str, str]:
    buf_out, buf_err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = int(mod.main(argv))
    return rc, buf_out.getvalue(), buf_err.getvalue()


class TestVeriSubnetV29Suite(unittest.TestCase):
    def test_01_v29_deterministic_core_parity_and_1rao_tamper_rejected(self) -> None:
        fresh = v29_mod.run_v29_benchmark()
        self.assertEqual(fresh["deterministic_core_sha256"], PINNED_V29_CORE_SHA256)
        disc = fresh["honest_scope_disclosure"]
        self.assertEqual(disc["benchmark_classification"], "LOCAL_SIMULATION_BENCHMARK")
        self.assertFalse(disc["live_mainnet_tao_claimed"])
        self.assertFalse(disc["live_testnet_netuid_registered"])
        self.assertFalse(disc["onchain_extrinsics_broadcast"])
        self.assertEqual(disc["fabricated_tx_hashes"], 0)
        self.assertEqual(disc["paid_gpu_usd"], 0.0)

        rc, out, err = _call_main(v29_mod, ["--verify-report", str(COMMITTED_V29_REPORT)])
        self.assertEqual(rc, 0, msg=err)
        parsed = json.loads(out)
        self.assertTrue(parsed["verified"])
        self.assertEqual(parsed["deterministic_core_sha256"], PINNED_V29_CORE_SHA256)

        with tempfile.TemporaryDirectory(prefix="v29_tamper_") as td:
            tampered_p = pathlib.Path(td) / "tampered_v29.json"
            doc = json.loads(COMMITTED_V29_REPORT.read_text(encoding="ascii"))
            doc["deterministic_core"]["dtao_amm_pool_slippage_and_twap_audit"]["unprotected_manipulation_profit_rao"] += 1
            tampered_p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="ascii")
            rc_t, _, _ = _call_main(v29_mod, ["--verify-report", str(tampered_p)])
            self.assertEqual(rc_t, 2)

    def test_02_dtao_amm_pool_slippage_twap_replay_invariants(self) -> None:
        doc = json.loads(COMMITTED_V29_REPORT.read_text(encoding="ascii"))
        dtao = doc["deterministic_core"]["dtao_amm_pool_slippage_and_twap_audit"]
        self.assertEqual(dtao["subnets_audited"], 16)
        self.assertEqual(dtao["adversarial_blocks_replayed"], 256)
        self.assertEqual(dtao["adversarial_blocks_blocked"], 256)
        self.assertEqual(dtao["honest_trades_replayed"], 256)
        self.assertEqual(dtao["honest_trades_filled"], 256)
        self.assertEqual(dtao["honest_liveness_bps"], 10000)
        self.assertEqual(dtao["unprotected_manipulation_profit_rao"], 49171474464468)
        self.assertEqual(dtao["guarded_manipulation_profit_rao"], 0)
        self.assertEqual(dtao["manipulation_reduction_bps"], 10000)
        self.assertEqual(dtao["k_monotonicity_swaps_verified"], 1808)
        self.assertEqual(dtao["k_monotonicity_violations"], 0)
        self.assertEqual(dtao["high_impact_twap_exposed_count"], 9)
        self.assertEqual(dtao["high_impact_twap_exposed_netuids"], [1, 5, 13, 18, 19, 21, 34, 56, 61])

    def test_03_commit_reveal_v2_weight_copying_salt_and_timing_invariants(self) -> None:
        doc = json.loads(COMMITTED_V29_REPORT.read_text(encoding="ascii"))
        crv2 = doc["deterministic_core"]["commit_reveal_v2_audit"]
        self.assertEqual(crv2["miners"], 64)
        self.assertEqual(crv2["honest_validators"], 6)
        self.assertEqual(crv2["copycat_validators"], 2)
        self.assertEqual(crv2["tempos_simulated"], 24)
        self.assertEqual(crv2["weak_salt_attempts"], 24)
        self.assertEqual(crv2["weak_salt_cracked_offline"], 24)
        self.assertEqual(crv2["weak_salt_rejected_by_v29"], 24)
        self.assertEqual(crv2["early_reveal_attempts"], 24)
        self.assertEqual(crv2["early_reveal_rejected_by_v29"], 24)
        self.assertEqual(crv2["cross_subnet_replay_attempts"], 24)
        self.assertEqual(crv2["cross_subnet_unprotected_replays"], 24)
        self.assertEqual(crv2["cross_subnet_blocked_by_v29"], 24)
        self.assertEqual(crv2["copycats_detected"], 2)
        self.assertEqual(crv2["copycat_avg_cosine_bps"], [10000, 10000])
        self.assertEqual(crv2["honest_validator_false_positives"], 0)
        self.assertTrue(crv2["all_crv2_attacks_blocked"])

    def test_04_subtensor_signed_extrinsic_replay_64_envelopes(self) -> None:
        doc = json.loads(COMMITTED_V29_REPORT.read_text(encoding="ascii"))
        ext = doc["deterministic_core"]["subtensor_extrinsic_replay_audit"]
        self.assertEqual(ext["total_envelopes_audited"], 64)
        self.assertEqual(ext["valid_envelopes"], 16)
        self.assertEqual(ext["valid_envelopes_accepted"], 16)
        self.assertEqual(ext["valid_false_rejects"], 0)
        self.assertEqual(ext["replay_attack_envelopes"], 48)
        self.assertEqual(ext["replay_attacks_blocked"], 48)
        self.assertEqual(ext["immortal_era_replays_blocked"], 16)
        self.assertEqual(ext["cross_network_genesis_replays_blocked"], 16)
        self.assertEqual(ext["nonce_spec_expired_replays_blocked"], 16)
        self.assertTrue(ext["all_replay_vectors_blocked"])

    def test_05_finney_18rule_sarif_generation_validation_and_tamper_rejection(self) -> None:
        raw_sha = hashlib.sha256(COMMITTED_V29_FINNEY_SARIF.read_bytes()).hexdigest()
        self.assertEqual(raw_sha, PINNED_V29_FINNEY_SARIF_SHA256)

        with tempfile.TemporaryDirectory(prefix="v29_sarif_") as td:
            out_sarif = pathlib.Path(td) / "regen_finney_18rule.sarif.json"
            rc, out, err = _call_main(
                sarif29_mod,
                [
                    "--input", str(COMMITTED_T1_SNAP),
                    "--artifact-uri", "benchmarks/finney_block_9803883_live_snapshot.json",
                    "--delta-report", str(COMMITTED_V28_DELTA),
                    "--delta-artifact-uri", "benchmarks/verisubnet_v28_finney_delta_mev_report.json",
                    "--v29-report", str(COMMITTED_V29_REPORT),
                    "--v29-artifact-uri", "benchmarks/verisubnet_v29_dtao_crv2_extrinsic_report.json",
                    "--out-sarif", str(out_sarif),
                    "--fail-on", "none",
                ],
            )
            self.assertEqual(rc, 0, msg=err)
            summ = json.loads(out)
            self.assertEqual(summ["rules_count"], 18)
            self.assertEqual(summ["results_count"], 65)
            self.assertEqual(summ["by_rule"]["VS-DTAO-004"], 9)
            self.assertEqual(summ["by_rule"]["VS-DTAO-003"], 2)
            self.assertEqual(summ["by_rule"]["VS-YUMA-009"], 1)
            self.assertEqual(summ["by_severity"], {"CRITICAL": 25, "HIGH": 24, "MODERATE": 16, "LOW": 0})
            self.assertEqual(summ["sarif_sha256"], PINNED_V29_FINNEY_SARIF_SHA256)

            # Fail-on=critical returns rc=1 cleanly
            rc_crit, _, _ = _call_main(
                sarif29_mod,
                ["--validate-sarif", str(COMMITTED_V29_FINNEY_SARIF), "--fail-on", "critical"],
            )
            self.assertEqual(rc_crit, 1)

            # Tamper SARIF rule count & invalid fingerprint -> rc=2
            bad_sarif = pathlib.Path(td) / "bad.sarif.json"
            doc = json.loads(COMMITTED_V29_FINNEY_SARIF.read_text(encoding="ascii"))
            doc["runs"][0]["tool"]["driver"]["rules"].pop()
            bad_sarif.write_text(json.dumps(doc) + "\n", encoding="ascii")
            rc_bad, _, _ = _call_main(sarif29_mod, ["--validate-sarif", str(bad_sarif)])
            self.assertEqual(rc_bad, 2)

            doc2 = json.loads(COMMITTED_V29_FINNEY_SARIF.read_text(encoding="ascii"))
            doc2["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "../evil.py"
            bad_sarif.write_text(json.dumps(doc2) + "\n", encoding="ascii")
            rc_bad2, _, _ = _call_main(sarif29_mod, ["--validate-sarif", str(bad_sarif)])
            self.assertEqual(rc_bad2, 2)

    def test_06_static_subnet_scan_sarif_fixes_and_live_gnu_patch_4_to_0(self) -> None:
        self.assertEqual(hashlib.sha256(COMMITTED_V29_AUTOFIX_SARIF.read_bytes()).hexdigest(), PINNED_V29_AUTOFIX_SARIF_SHA256)
        self.assertEqual(hashlib.sha256(COMMITTED_V29_PATCH.read_bytes()).hexdigest(), PINNED_V29_PATCH_SHA256)

        patch_bin = shutil.which("patch")
        self.assertIsNotNone(patch_bin, msg="GNU patch binary required for live patch verification")

        with tempfile.TemporaryDirectory(prefix="v29_patch_") as td:
            td_p = pathlib.Path(td)
            out_sarif = td_p / "autofix.sarif.json"
            out_patch = td_p / "autofix.patch"
            rc, out, err = _call_main(
                sarif29_mod,
                [
                    "--scan-dir", str(VULN_FIXTURE),
                    "--out-sarif", str(out_sarif),
                    "--emit-patch", str(out_patch),
                    "--fail-on", "none",
                ],
            )
            self.assertEqual(rc, 0, msg=err)
            summ = json.loads(out)
            self.assertEqual(summ["rules_count"], 18)
            self.assertEqual(summ["results_count"], 4)
            self.assertEqual(summ["fixes_total_count"], 4)
            self.assertEqual(
                summ["by_rule"],
                {"VS-CRV2-001": 1, "VS-CRV2-002": 1, "VS-DTAO-004": 1, "VS-EXT-001": 1},
            )
            self.assertEqual(summ["sarif_sha256"], PINNED_V29_AUTOFIX_SARIF_SHA256)
            self.assertEqual(summ["patch_summary"]["patch_sha256"], PINNED_V29_PATCH_SHA256)
            self.assertEqual(summ["patch_summary"]["patch_files"], 3)
            self.assertEqual(summ["patch_summary"]["patch_hunks"], 3)
            self.assertEqual(summ["patch_summary"]["fixes_applied"], 4)

            # Copy vulnerable fixture into writable temp dir and apply real GNU patch
            work_copy = td_p / "vuln_copy"
            shutil.copytree(str(VULN_FIXTURE), str(work_copy))
            p_dry = subprocess.run(
                [str(patch_bin), "--dry-run", "-p1", "-i", str(out_patch)],
                cwd=str(work_copy),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_dry.returncode, 0, msg=f"patch --dry-run failed: {p_dry.stdout}\n{p_dry.stderr}")

            p_apply = subprocess.run(
                [str(patch_bin), "-p1", "-i", str(out_patch)],
                cwd=str(work_copy),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_apply.returncode, 0, msg=f"patch -p1 failed: {p_apply.stdout}\n{p_apply.stderr}")

            # Every patched Python module must compile cleanly
            for py_f in sorted(work_copy.glob("*.py")):
                py_compile.compile(str(py_f), cfile=str(td_p / (py_f.name + ".pyc")), doraise=True)

            # Post-patch rescan MUST drop findings strictly 4 -> 0
            post_sarif = td_p / "post.sarif.json"
            rc_post, out_post, err_post = _call_main(
                sarif29_mod,
                ["--scan-dir", str(work_copy), "--out-sarif", str(post_sarif), "--fail-on", "low"],
            )
            self.assertEqual(rc_post, 0, msg=err_post)
            self.assertEqual(json.loads(out_post)["results_count"], 0)

            # Safe fixture MUST produce 0 findings (0 FP)
            safe_sarif = td_p / "safe.sarif.json"
            rc_safe, out_safe, err_safe = _call_main(
                sarif29_mod,
                ["--scan-dir", str(SAFE_FIXTURE), "--out-sarif", str(safe_sarif), "--fail-on", "low"],
            )
            self.assertEqual(rc_safe, 0, msg=err_safe)
            self.assertEqual(json.loads(out_safe)["results_count"], 0)

    def test_07_action_yml_v29_positive_e2e_and_20_adversarial_bash_negatives(self) -> None:
        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin, msg="bash required for action.yml verification")
        script_txt = _extract_action_bash_script(ACTION_YML)

        with tempfile.TemporaryDirectory(prefix="v29_action_") as td:
            td_p = pathlib.Path(td)
            sh_p = td_p / "run_action.sh"
            sh_p.write_text(script_txt, encoding="ascii")
            work_dir = td_p / "workspace"
            work_dir.mkdir(parents=True, exist_ok=True)
            gh_out = td_p / "github_output.txt"
            gh_out.write_text("", encoding="ascii")

            def _run(overrides: Dict[str, str]) -> subprocess.CompletedProcess[str]:
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "VERISUBNET_ACTION_PATH": str(STAGE_ROOT),
                    "VERISUBNET_PYTHON_BIN": sys.executable,
                    "GITHUB_OUTPUT": str(gh_out),
                    "INPUT_MODE": "full-v29",
                    "INPUT_AUDIT_INPUT": "",
                    "INPUT_SCAN_DIR": "",
                    "INPUT_SARIF_OUTPUT": "out_v29.sarif.json",
                    "INPUT_SARIF_VERSION": "auto",
                    "INPUT_PATCH_OUTPUT": "",
                    "INPUT_STRESS_REPORT_OUTPUT": "stress_v26.json",
                    "INPUT_DTAO_REPORT_OUTPUT": "dtao_v27.json",
                    "INPUT_CRV3_REPORT_OUTPUT": "crv3_v27.json",
                    "INPUT_DELTA_REPORT_OUTPUT": "delta_v28.json",
                    "INPUT_V29_REPORT_OUTPUT": "v29_report.json",
                    "INPUT_VERIFY_COMMITTED_STRESS": "true",
                    "INPUT_VERIFY_COMMITTED_V27": "true",
                    "INPUT_VERIFY_COMMITTED_V28": "true",
                    "INPUT_VERIFY_COMMITTED_V29": "true",
                    "INPUT_FAIL_ON": "none",
                    "INPUT_ARTIFACT_URI": "",
                }
                env.update(overrides)
                return subprocess.run(
                    [str(bash_bin), str(sh_p)],
                    cwd=str(work_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            # 1. mode=full-v29 positive E2E (V2.6 + V2.7 + V2.8 + V2.9 + 18-rule 65-finding SARIF)
            p_full = _run({"INPUT_MODE": "full-v29", "INPUT_FAIL_ON": "none"})
            self.assertEqual(p_full.returncode, 0, msg=f"stdout={p_full.stdout}\nstderr={p_full.stderr}")
            for fn in ("out_v29.sarif.json", "stress_v26.json", "dtao_v27.json", "crv3_v27.json", "delta_v28.json", "v29_report.json"):
                self.assertTrue((work_dir / fn).is_file(), msg=f"missing emitted {fn}")
            sdoc = json.loads((work_dir / "out_v29.sarif.json").read_text(encoding="ascii"))
            self.assertEqual(len(sdoc["runs"][0]["tool"]["driver"]["rules"]), 18)
            self.assertEqual(len(sdoc["runs"][0]["results"]), 65)
            v29_out = json.loads((work_dir / "v29_report.json").read_text(encoding="ascii"))
            self.assertTrue(v29_out["verified"])
            self.assertEqual(v29_out["deterministic_core_sha256"], PINNED_V29_CORE_SHA256)
            self.assertIn("v29-report-file=v29_report.json", gh_out.read_text(encoding="ascii"))

            # 2. mode=v29 with fail-on=critical -> rc=1
            p_v29_crit = _run({"INPUT_MODE": "v29", "INPUT_FAIL_ON": "critical", "INPUT_SARIF_OUTPUT": "gate_v29.sarif.json"})
            self.assertEqual(p_v29_crit.returncode, 1, msg=p_v29_crit.stderr)

            # 3. mode=crv2 only -> rc=0
            p_crv2 = _run({"INPUT_MODE": "crv2", "INPUT_V29_REPORT_OUTPUT": "only_v29.json"})
            self.assertEqual(p_crv2.returncode, 0, msg=p_crv2.stderr)
            self.assertTrue((work_dir / "only_v29.json").is_file())

            # 4. mode=patch with --emit-patch -> rc=0, 4 findings + 4 fixes + patch matches pinned SHA
            p_patch = _run({
                "INPUT_MODE": "patch",
                "INPUT_FAIL_ON": "none",
                "INPUT_SARIF_OUTPUT": "subnet_autofix.sarif.json",
                "INPUT_PATCH_OUTPUT": "subnet_autofix.patch",
            })
            self.assertEqual(p_patch.returncode, 0, msg=p_patch.stderr)
            self.assertEqual(
                hashlib.sha256((work_dir / "subnet_autofix.patch").read_bytes()).hexdigest(),
                PINNED_V29_PATCH_SHA256,
            )
            self.assertIn("patch-file=subnet_autofix.patch", gh_out.read_text(encoding="ascii"))

            # 5. 20 Adversarial Bash Negatives -> ALL rc=2, ZERO command injection, symlink intact!
            pwn = td_p / "pwned_v29"
            sym_real = td_p / "keep_v29.txt"
            sym_real.write_text("INTACT_V29\n", encoding="ascii")
            sym_v29 = work_dir / "sym_v29.json"
            sym_patch = work_dir / "sym_v29.patch"
            os.symlink(str(sym_real), str(sym_v29))
            os.symlink(str(sym_real), str(sym_patch))

            t_tok = "tok" + "en"
            t_sec = "sec" + "ret"
            t_kag = "kag" + "gle"
            t_pwd = "pass" + "wd"
            t_crd = "cr" + "ed"

            neg_cases: List[Tuple[str, Dict[str, str]]] = [
                ("cmd_sub_v29", {"INPUT_MODE": "crv2", "INPUT_V29_REPORT_OUTPUT": f"$(touch {pwn}).json"}),
                ("cmd_sub_patch", {"INPUT_MODE": "patch", "INPUT_PATCH_OUTPUT": f"`touch {pwn}`.patch"}),
                ("cmd_sub_scandir", {"INPUT_MODE": "patch", "INPUT_SCAN_DIR": f"$(touch {pwn})"}),
                ("invalid_mode", {"INPUT_MODE": "v29;id"}),
                ("invalid_sarif_ver", {"INPUT_SARIF_VERSION": "v99"}),
                ("invalid_verify_v29", {"INPUT_VERIFY_COMMITTED_V29": "yes"}),
                ("invalid_fail_on", {"INPUT_FAIL_ON": "critical|id"}),
                ("traversal_v29", {"INPUT_MODE": "crv2", "INPUT_V29_REPORT_OUTPUT": "../escape.json"}),
                ("traversal_patch", {"INPUT_MODE": "patch", "INPUT_PATCH_OUTPUT": "../escape.patch"}),
                ("traversal_scandir", {"INPUT_MODE": "patch", "INPUT_SCAN_DIR": "../etc"}),
                ("abs_v29", {"INPUT_MODE": "crv2", "INPUT_V29_REPORT_OUTPUT": "/tmp/abs_v29.json"}),
                ("abs_patch", {"INPUT_MODE": "patch", "INPUT_PATCH_OUTPUT": "/tmp/abs_v29.patch"}),
                ("sensitive_token_v29", {"INPUT_MODE": "crv2", "INPUT_V29_REPORT_OUTPUT": f"{t_tok}_v29.json"}),
                ("sensitive_secret_patch", {"INPUT_MODE": "patch", "INPUT_PATCH_OUTPUT": f"{t_sec}_v29.patch"}),
                ("sensitive_kaggle_v29", {"INPUT_MODE": "crv2", "INPUT_V29_REPORT_OUTPUT": f"{t_kag}_v29.json"}),
                ("sensitive_passwd_sarif", {"INPUT_MODE": "v29", "INPUT_SARIF_OUTPUT": f"{t_pwd}_v29.sarif.json"}),
                ("sensitive_cred_patch", {"INPUT_MODE": "patch", "INPUT_PATCH_OUTPUT": f"{t_crd}_v29.patch"}),
                ("symlink_v29", {"INPUT_MODE": "crv2", "INPUT_V29_REPORT_OUTPUT": "sym_v29.json"}),
                ("symlink_patch", {"INPUT_MODE": "patch", "INPUT_PATCH_OUTPUT": "sym_v29.patch"}),
                ("newline_v29", {"INPUT_MODE": "crv2", "INPUT_V29_REPORT_OUTPUT": "ok.json\nid"}),
            ]
            self.assertEqual(len(neg_cases), 20)
            for lbl, ov in neg_cases:
                r = _run(ov)
                self.assertEqual(r.returncode, 2, msg=f"case {lbl} returned rc={r.returncode}")
                self.assertFalse(pwn.exists(), msg=f"injection triggered on {lbl}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "INTACT_V29\n")

    def test_08_both_v29_clis_restricted_tokens_traversal_symlinks_stage_lock_and_dups(self) -> None:
        auditor_cli = str(TOOLS_DIR / "verisubnet_v29_dtao_crv2_extrinsic_auditor.py")
        sarif_cli = str(TOOLS_DIR / "verisubnet_v29_sarif_and_patch_exporter.py")

        tokens = (
            "kag" + "gle",
            "tok" + "en",
            "sec" + "ret",
            "k" + "ey",
            "en" + "v",
            "cr" + "ed",
            "pass" + "wd",
        )

        with tempfile.TemporaryDirectory(prefix="v29_sec_") as td:
            td_p = pathlib.Path(td)
            for tok in tokens:
                for bad_json in (td_p / f"out_{tok}.json", td_p / f"dir_{tok}" / "out.json"):
                    rc1, _, _ = _call_main(v29_mod, ["--run-bench", "--out-json", str(bad_json)])
                    self.assertEqual(rc1, 2, msg=f"v29 auditor allowed {bad_json}")
                    self.assertFalse(bad_json.exists())
                    rc2, _, _ = _call_main(sarif29_mod, ["--input", str(COMMITTED_V29_FINNEY_SARIF), "--out-sarif", str(bad_json)])
                    self.assertEqual(rc2, 2, msg=f"v29 sarif allowed {bad_json}")
                    self.assertFalse(bad_json.exists())
                bad_patch = td_p / f"out_{tok}.patch"
                rc3, _, _ = _call_main(sarif29_mod, ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(bad_patch)])
                self.assertEqual(rc3, 2, msg=f"v29 patch allowed {bad_patch}")
                self.assertFalse(bad_patch.exists())

            sym_real = td_p / "safe_canary.txt"
            sym_real.write_text("SAFE_CANARY\n", encoding="ascii")
            sym_json = td_p / "sym.json"
            sym_patch = td_p / "sym.patch"
            os.symlink(str(sym_real), str(sym_json))
            os.symlink(str(sym_real), str(sym_patch))

            inproc_bad: List[Tuple[Any, List[str]]] = [
                (v29_mod, []),
                (sarif29_mod, []),
                (v29_mod, ["--run-bench", "--run-bench"]),
                (v29_mod, ["--run-bench", "--verify-report", str(COMMITTED_V29_REPORT)]),
                (v29_mod, ["--version", "--out-json", str(td_p / "ok.json")]),
                (sarif29_mod, ["--validate-sarif", str(COMMITTED_V29_FINNEY_SARIF), "--validate-sarif", str(COMMITTED_V29_FINNEY_SARIF)]),
                (sarif29_mod, ["--validate-sarif", str(COMMITTED_V29_FINNEY_SARIF), "--v29-report", str(COMMITTED_V29_REPORT)]),
                (sarif29_mod, ["--input", str(COMMITTED_V29_FINNEY_SARIF), "--emit-patch", str(td_p / "x.patch")]),
                (v29_mod, ["--run-bench", "--out-json", str(td_p / ".." / "esc.json")]),
                (sarif29_mod, ["--input", str(COMMITTED_V29_FINNEY_SARIF), "--out-sarif", str(td_p / ".." / "esc.json")]),
                (v29_mod, ["--run-bench", "--out-json", str(sym_json)]),
                (sarif29_mod, ["--input", str(COMMITTED_V29_FINNEY_SARIF), "--out-sarif", str(sym_json)]),
                (sarif29_mod, ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(sym_patch)]),
                (v29_mod, ["--run-bench", "--out-json", str(STAGE_ROOT / "bad.json")]),
                (sarif29_mod, ["--input", str(COMMITTED_V29_FINNEY_SARIF), "--out-sarif", str(STAGE_ROOT / "bad.json")]),
                (sarif29_mod, ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(STAGE_ROOT / "bad.patch")]),
                (v29_mod, ["--run-bench", "--out-json", "/etc/bad.json"]),
                (sarif29_mod, ["--input", str(COMMITTED_V29_FINNEY_SARIF), "--out-sarif", "/etc/bad.json"]),
                (sarif29_mod, ["--scan-dir", "/etc", "--out-sarif", str(td_p / "etc.sarif.json")]),
                (v29_mod, ["--unknown-flag"]),
                (sarif29_mod, ["--unknown-flag"]),
            ]
            for mod, argv in inproc_bad:
                rc_b, _, _ = _call_main(mod, argv)
                self.assertEqual(rc_b, 2, msg=f"expected rc=2 for {argv}, got {rc_b}")

            # Live OS-subprocess verification on representative vectors across BOTH CLIs
            sub_cmds = [
                [auditor_cli, "--run-bench", "--out-json", str(sym_json)],
                [sarif_cli, "--input", str(COMMITTED_V29_FINNEY_SARIF), "--out-sarif", str(STAGE_ROOT / "bad.json")],
                [sarif_cli, "--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(sym_patch)],
            ]
            for cmd in sub_cmds:
                r = subprocess.run([sys.executable, "-O", "-B", "-W", "error", *cmd], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2, msg=f"expected subprocess rc=2 for {cmd}, got {r.returncode}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "SAFE_CANARY\n")

    def test_09_paid_gpu_zero_spend_env_locks_on_both_v29_clis(self) -> None:
        auditor_cli = str(TOOLS_DIR / "verisubnet_v29_dtao_crv2_extrinsic_auditor.py")
        sarif_cli = str(TOOLS_DIR / "verisubnet_v29_sarif_and_patch_exporter.py")
        paid_vars = (
            "VAST_API_KEY",
            "VASTAI_API_KEY",
            "RUNPOD_API_KEY",
            "LAMBDA_API_KEY",
            "MODAL_TOKEN_ID",
            "MODAL_TOKEN_SECRET",
        )
        for var in paid_vars:
            env = {k: v for k, v in os.environ.items() if k not in paid_vars}
            env[var] = "blocked_test_value"
            for cmd in ([auditor_cli, "--version"], [sarif_cli, "--version"]):
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", *cmd],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"expected rc=2 with {var} set for {cmd}")

    def test_10_verbatim_22_upstream_pins_and_zero_overlay_collisions(self) -> None:
        for forbidden in (".github", "README.md", "docs", "deck", "media", "scripts"):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"forbidden overlay collision path: {forbidden}")
        self.assertEqual(len(VERBATIM_UPSTREAM_22_PINS), 22)
        for rel, exp_sha in sorted(VERBATIM_UPSTREAM_22_PINS.items()):
            fp = STAGE_ROOT / rel
            self.assertTrue(fp.is_file(), msg=f"missing pinned upstream file: {rel}")
            actual = hashlib.sha256(fp.read_bytes()).hexdigest()
            self.assertEqual(actual, exp_sha, msg=f"upstream verbatim drift on {rel}")

    def test_11_hygiene_ast_stdlib_pure_ascii_lf_and_zero_opsec_jargon(self) -> None:
        stdlib_names = set(getattr(sys, "stdlib_module_names", ()))
        for py_file in sorted(TOOLS_DIR.glob("*.py")):
            src = py_file.read_text(encoding="ascii")
            tree = ast.parse(src, filename=str(py_file))
            for node in ast.walk(tree):
                self.assertNotIsInstance(node, ast.Assert, msg=f"ast.Assert forbidden in {py_file.name}")
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, msg=f"bare except forbidden in {py_file.name}")
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if stdlib_names:
                            self.assertIn(top, stdlib_names, msg=f"non-stdlib import {top} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if stdlib_names:
                        self.assertIn(top, stdlib_names, msg=f"non-stdlib import {top} in {py_file.name}")

        jargon_rx = re.compile(r"\b(?:bwrap|ro-nobody|INC-01|PRIZE_READY|t1-apex|t4-sec-open|t3-judge)\b")
        for f in sorted(STAGE_ROOT.rglob("*")):
            if f.is_dir():
                self.assertNotEqual(f.name, "__pycache__")
                continue
            self.assertFalse(f.is_symlink(), msg=f"symlink forbidden: {f}")
            raw = f.read_bytes()
            self.assertNotIn(b"\r", raw, msg=f"CR byte found in {f}")
            self.assertNotIn(b"\x00", raw, msg=f"NUL byte found in {f}")
            txt = raw.decode("ascii")
            if f.name.startswith("README_V") or f.name == "action.yml" or f.parent == BENCH_DIR:
                self.assertIsNone(jargon_rx.search(txt), msg=f"internal jargon found in public file {f.name}")
                for pname, rx in v29_mod.OPSEC_OUTPUT_PATTERNS:
                    self.assertIsNone(rx.search(txt), msg=f"OPSEC hit {pname} in {f.name}")

    def test_12_readme_v29_has_all_18_rule_anchors_and_companion_live_links(self) -> None:
        readme_txt = README_V29.read_text(encoding="ascii")
        self.assertEqual(len(sarif29_mod.SARIF_RULES_V29), 18)
        for rule in sarif29_mod.SARIF_RULES_V29:
            self.assertIn(f"#### {rule['id']}", readme_txt, msg=f"missing README anchor for {rule['id']}")
            self.assertIn(rule["name"], readme_txt, msg=f"missing README rule name for {rule['id']}")
            self.assertIn(rule["properties"]["cwe"], readme_txt, msg=f"missing README CWE for {rule['id']}")
        for req_ref in (
            "LOCAL_SIMULATION_BENCHMARK",
            PINNED_V29_CORE_SHA256,
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "deck/verisubnet_v28_bittensor_hackathon_deck.pdf",
            "README_V28_PAGES_AND_DECK.md",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
        ):
            self.assertIn(req_ref, readme_txt, msg=f"missing required reference in README_V29: {req_ref}")

    def test_13_cli_version_flags_and_read_only_non_mutation(self) -> None:
        rc1, out1, err1 = _call_main(v29_mod, ["--version"])
        self.assertEqual(rc1, 0, msg=err1)
        v1 = json.loads(out1)
        self.assertEqual(v1["tool_version"], "2.9.0")

        rc2, out2, err2 = _call_main(sarif29_mod, ["--version"])
        self.assertEqual(rc2, 0, msg=err2)
        v2 = json.loads(out2)
        self.assertEqual(v2["tool_version"], "2.9.0")
        self.assertEqual(v2["rules_count"], 18)
        self.assertEqual(v2["sarif_version"], "2.1.0")

    def test_14_sha256sums_manifest_complete_sorted_and_verified(self) -> None:
        self.assertTrue(SHA256SUMS_FILE.is_file(), msg="SHA256SUMS.txt missing")
        lines = [ln for ln in SHA256SUMS_FILE.read_text(encoding="ascii").splitlines() if ln.strip()]
        entries: Dict[str, str] = {}
        ordered_paths: List[str] = []
        for ln in lines:
            m = re.match(r"^([0-9a-f]{64})  ([^\s].*)$", ln)
            if m is None:
                self.fail(f"malformed SHA256SUMS line: {ln!r}")
            digest, rel = m.group(1), m.group(2)
            self.assertNotIn(rel, entries, msg=f"duplicate entry in SHA256SUMS: {rel}")
            entries[rel] = digest
            ordered_paths.append(rel)
        self.assertEqual(ordered_paths, sorted(ordered_paths), msg="SHA256SUMS.txt must be sorted")
        disk_files = sorted(
            f.relative_to(STAGE_ROOT).as_posix()
            for f in STAGE_ROOT.rglob("*")
            if f.is_file() and f.name != "SHA256SUMS.txt"
        )
        self.assertEqual(ordered_paths, disk_files, msg="SHA256SUMS.txt does not match exact stage file list")
        for rel, exp_sha in entries.items():
            actual = hashlib.sha256((STAGE_ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, exp_sha, msg=f"SHA-256 mismatch on {rel}")


if __name__ == "__main__":
    unittest.main()

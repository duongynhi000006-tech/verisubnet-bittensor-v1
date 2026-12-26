#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Comprehensive Unit & Adversarial Security Test Suite for VeriSubnet V2.7:
  - Dynamic-TAO (dTAO) constant-product AMM exact integer invariants (k & isqrt(k) monotonicity,
    0 rounding leak vs naive ceil bug, 100-tempo sandwich MEV defense, 28%-cartel alpha dump
    defense, 100-block whale flash-unstake circuit breaker, 0-rao conservation drift)
  - Real Finney Mainnet Block #9,800,186 16-subnet dTAO Alpha-Pool live parity & 12 findings
  - Commit-Reveal v3 (CRv3) exact integer Cosine & tie-aware Spearman rank correlation,
    lag-0 Sybil-cartel clique detection, lag-1/lag-2 & nonlinear rank-preserving delayed copier
    detection (6/6 recall, 0/6 honest FP, 0-rao attacker capture, 0-rao drift)
  - Strict 12-rule OASIS SARIF 2.1.0 exporter, Finney 53-finding parity (41 Yuma + 12 dTAO),
    multi-report merge, legacy SARIF upgrade & structural negative tamper matrix
  - Zero-injection composite GitHub Action (`action.yml`) V2.7 E2E (`all`, `v27`, `dtao`, `crv3`)
    + 15 live adversarial bash negative tests (rc=2)
  - Restricted output token (7/7 leaf+parent), traversal, symlink, duplicate-flag & stage-root
    write-lock negative tests across ALL 3 new V2.7 CLIs (rc=2)
  - Verbatim 7/7 sealed V2.6 SHA-256 pin verification, zero collisions (.github/, README.md,
    docs/, deck/, media/, scripts/), AST hygiene, OPSEC, Pure-ASCII LF & SHA256SUMS completeness
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import ast
import copy
import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = STAGE_ROOT / "tools"
BENCH_DIR = STAGE_ROOT / "benchmarks"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verisubnet_v27_dtao_amm_auditor as dtao_mod
import verisubnet_v27_crv3_collusion_detector as crv3_mod
import verisubnet_v27_sarif_exporter as sarif27_mod

COMMITTED_DTAO_JSON = BENCH_DIR / "verisubnet_v27_dtao_amm_audit_report.json"
COMMITTED_CRV3_JSON = BENCH_DIR / "verisubnet_v27_crv3_collusion_report.json"
COMMITTED_SARIF_V27 = BENCH_DIR / "verisubnet_v27_finney_12rule_code_scanning.sarif.json"
ACTION_YML = STAGE_ROOT / "action.yml"
README_V27 = STAGE_ROOT / "README_V27_DTAO_CRV3_AND_CI.md"
LICENSE_FILE = STAGE_ROOT / "LICENSE"
SHA256SUMS_FILE = STAGE_ROOT / "SHA256SUMS.txt"

PINNED_DTAO_CORE_SHA256 = "65b21056e072ef62906f0f4dad4fbaca5ee9ede1bbedab30c6e4dfa1881be617"
PINNED_CRV3_CORE_SHA256 = "3a81445991032edf039c618d93e37ebbf2dbb5810d7451ed155cfb47fb45347c"
PINNED_FINNEY_V27_SARIF_SHA256 = "2b2bf3c9b59c091452808273786a9d0819f78247c661096ee2a876b50a35e5ea"

VERBATIM_V26_PINS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "README_V26_STRESS_AND_CI.md": "5521b83bb6cb8578fa750cfae1ba4bbd58c656725abbccf4d0e14197f16a58b7",
    "benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json": "c8cd70d9cf71675619eb347493e062e71200c44290c7a3996a130f21de70fa89",
    "benchmarks/verisubnet_v26_finney_code_scanning.sarif.json": "b716168087533ae55921dde7429d82721f2f3293ce9c1b658c13d188c3b64fdb",
    "tests/test_verisubnet_v26_stress_and_sarif.py": "9281c439c30c7f0d27f0b3fbd560c1335aa79bdc4b63eacbe3f0015fca647350",
    "tools/verisubnet_v26_adversarial_stress_bench.py": "45ea5e5b916900781970ab0b163c643417bcc438c0a8d4b0d2df3b9879340cac",
    "tools/verisubnet_v26_sarif_exporter.py": "e5610f33f535dd6e33e4b5a2dd44311e0bd433728d49add62d4fa18b414873d4",
}


def _extract_action_run_blocks(yaml_text: str) -> List[str]:
    blocks: List[str] = []
    lines = yaml_text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)run:\s*\|\s*$", lines[i])
        if m:
            base_indent = len(m.group(1))
            i += 1
            block_lines: List[str] = []
            body_indent: Optional[int] = None
            while i < len(lines):
                line = lines[i]
                if line.strip() == "":
                    block_lines.append("")
                    i += 1
                    continue
                cur_indent = len(line) - len(line.lstrip(" "))
                if cur_indent <= base_indent:
                    break
                if body_indent is None:
                    body_indent = cur_indent
                block_lines.append(line[body_indent:] if len(line) >= body_indent else line.lstrip(" "))
                i += 1
            blocks.append("\n".join(block_lines) + "\n")
        else:
            i += 1
    return blocks


def _find_optional_finney_snapshot() -> Optional[pathlib.Path]:
    env_p = os.environ.get("VERISUBNET_FINNEY_SNAPSHOT", "").strip()
    if env_p and os.path.isfile(env_p):
        return pathlib.Path(env_p)
    cands = (
        STAGE_ROOT / "artifacts" / "live_opentensor_yuma_audit_snapshot.json",
        STAGE_ROOT.parent
        / "bittensor_verisubnet_v23_live_subtensor_cli_stage"
        / "artifacts"
        / "live_opentensor_yuma_audit_snapshot.json",
        STAGE_ROOT.parent
        / "bittensor_verisubnet_v22_live_yuma_scanner_stage"
        / "artifacts"
        / "live_opentensor_yuma_audit_snapshot.json",
        pathlib.Path("/work/v23/artifacts/live_opentensor_yuma_audit_snapshot.json"),
    )
    for c in cands:
        if c.is_file():
            return c
    return None


class TestVeriSubnetV27DtaoCrv3AndSarif(unittest.TestCase):
    cached_dtao: Dict[str, Any] = {}
    cached_crv3: Dict[str, Any] = {}

    @classmethod
    def setUpClass(cls) -> None:
        cls.cached_dtao = dtao_mod.run_dtao_amm_stress_benchmark()
        cls.cached_crv3 = crv3_mod.run_crv3_collusion_benchmark()

    def test_01_dtao_amm_exact_integer_invariants_and_4_attacks(self) -> None:
        res = self.cached_dtao
        self.assertEqual(res["schema"], dtao_mod.REPORT_SCHEMA)
        self.assertEqual(res["deterministic_core_sha256"], PINNED_DTAO_CORE_SHA256)
        core = res["deterministic_core"]
        self.assertTrue(core["all_invariants_passed"])

        a1 = core["attacks"]["attack_1_dust_swap_rounding_drain_1000_trades"]
        self.assertEqual(a1["trades_executed"], 1000)
        self.assertEqual(a1["exact_floor_k_monotonic_trades"], 1000)
        self.assertEqual(a1["exact_floor_sqrt_k_monotonic_trades"], 1000)
        self.assertTrue(a1["exact_floor_k_preserved"])
        self.assertEqual(a1["exact_floor_rounding_leak_rao"], 0)
        self.assertEqual(a1["naive_ceil_k_breach_trades"], 500)
        self.assertTrue(a1["naive_ceil_k_strictly_degraded"])

        a2 = core["attacks"]["attack_2_sandwich_mev_frontrun_100_tempos"]
        self.assertGreater(a2["unprotected_attacker_profit_rao"], 5_000 * dtao_mod.RAO_PER_TAO)
        self.assertEqual(a2["protected_sandwiches_blocked"], 100)
        self.assertEqual(a2["protected_attacker_net_profit_rao"], 0)
        self.assertEqual(a2["protected_k_monotonic_tempos"], 100)
        self.assertTrue(a2["defended_zero_mev_extraction"])

        a3 = core["attacks"]["attack_3_cartel_alpha_emission_dump_100_tempos"]
        self.assertGreater(a3["unprotected_cartel_tao_drained_rao"], 200 * dtao_mod.RAO_PER_TAO)
        self.assertEqual(a3["protected_cartel_alpha_minted_rao"], 0)
        self.assertEqual(a3["protected_cartel_tao_drained_rao"], 0)
        self.assertEqual(a3["protected_emission_conservation_drift_rao"], 0)
        self.assertTrue(a3["protected_tau_reserves_strictly_growing"])
        self.assertTrue(a3["defended_zero_cartel_pool_drain"])

        a4 = core["attacks"]["attack_4_whale_flash_unstake_drain_100_blocks"]
        self.assertEqual(a4["unprotected_single_block_drain_bps"], 3333)
        self.assertEqual(a4["unprotected_single_block_price_crash_bps"], 5555)
        self.assertEqual(a4["protected_flash_drains_blocked"], 100)
        self.assertTrue(a4["defended_zero_unguarded_flash_drain"])

        disc = core["honest_scope_disclosure"]
        self.assertFalse(disc["live_testnet_netuid_registered"])
        self.assertFalse(disc["live_mainnet_tao_claimed"])
        self.assertFalse(disc["onchain_extrinsics_broadcast"])
        self.assertEqual(disc["fabricated_tx_hashes"], 0)
        self.assertEqual(disc["paid_gpu_usd"], 0.0)

    def test_02_dtao_real_finney_block_9800186_audit_and_live_snapshot_parity(self) -> None:
        fa = self.cached_dtao["deterministic_core"]["finney_block_9800186_dtao_audit"]
        self.assertEqual(fa["block_number"], 9800186)
        self.assertEqual(fa["subnets_audited"], 16)
        sc = fa["summary_counts"]
        self.assertEqual(sc["vs_dtao_001_thin_or_high_slippage"], 5)
        self.assertEqual(sc["vs_dtao_002_single_val_drain_ge_25pct"], 4)
        self.assertEqual(sc["vs_dtao_002_alpha_overhang_ge_2x"], 3)
        self.assertEqual(sc["total_dtao_findings"], 12)

        by_nid = {s["netuid"]: s for s in fa["subnets"]}
        self.assertEqual(by_nid[8]["top1_pool_drain_bps"], 4151)
        self.assertEqual(by_nid[34]["top1_pool_drain_bps"], 3554)
        self.assertEqual(by_nid[4]["top1_pool_drain_bps"], 3058)
        self.assertEqual(by_nid[18]["top1_pool_drain_bps"], 2711)
        self.assertEqual(by_nid[51]["alpha_overhang_bps"], 30208)
        self.assertEqual(by_nid[21]["whale_1000tao_price_impact_bps"], 3659)

        finney_snap = _find_optional_finney_snapshot()
        if finney_snap is not None:
            doc = dtao_mod.load_strict_json_file(finney_snap, label="finney_snap")
            live = dtao_mod.run_dtao_amm_stress_benchmark(finney_snapshot_doc=doc)
            self.assertEqual(live["deterministic_core_sha256"], PINNED_DTAO_CORE_SHA256)

    def test_03_dtao_committed_report_verification_and_1rao_tamper_rejection(self) -> None:
        committed = dtao_mod.load_strict_json_file(COMMITTED_DTAO_JSON, label="committed_dtao")
        self.assertEqual(committed["deterministic_core_sha256"], PINNED_DTAO_CORE_SHA256)
        ver = dtao_mod.verify_committed_dtao_report(COMMITTED_DTAO_JSON)
        self.assertTrue(ver["verified"])

        with tempfile.TemporaryDirectory(prefix="v27_dtao_tamper_") as td:
            bad_p = pathlib.Path(td) / "tampered_dtao.json"
            mut = copy.deepcopy(committed)
            mut["deterministic_core"]["attacks"]["attack_3_cartel_alpha_emission_dump_100_tempos"]["protected_cartel_tao_drained_rao"] = 1
            bad_p.write_text(json.dumps(mut, indent=2, sort_keys=True) + "\n", encoding="ascii")
            proc = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", str(TOOLS_DIR / "verisubnet_v27_dtao_amm_auditor.py"), "--verify-report", str(bad_p)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("tampered", proc.stderr.lower())

    def test_04_crv3_exact_integer_cosine_and_tie_aware_spearman_math(self) -> None:
        # Exact identity, orthogonal, anti-correlated, tie-handling, and nonlinear monotonic invariance
        u = [100, 200, 300, 400, 500, 600]
        v_nonlinear = [x * x * x for x in u]
        self.assertEqual(crv3_mod.cosine_similarity_bps(u, u), 10000)
        self.assertEqual(crv3_mod.spearman_rank_corr_bps(u, u), 10000)
        self.assertEqual(crv3_mod.spearman_rank_corr_bps(u, list(reversed(u))), -10000)
        self.assertLess(crv3_mod.cosine_similarity_bps(u, v_nonlinear), 9500)
        self.assertEqual(crv3_mod.spearman_rank_corr_bps(u, v_nonlinear), 10000)
        # Tie-averaged rank stability
        tied = [10, 10, 20, 30, 30, 40]
        self.assertEqual(crv3_mod.spearman_rank_corr_bps(tied, [x * 5 + 7 for x in tied]), 10000)

    def test_05_crv3_collusion_benchmark_100pct_precision_recall_and_zero_capture(self) -> None:
        res = self.cached_crv3
        self.assertEqual(res["schema"], crv3_mod.REPORT_SCHEMA)
        self.assertEqual(res["deterministic_core_sha256"], PINNED_CRV3_CORE_SHA256)
        core = res["deterministic_core"]
        self.assertTrue(core["all_invariants_passed"])

        dm = core["detection_metrics"]
        self.assertEqual(dm["true_positives"], 6)
        self.assertEqual(dm["false_positives"], 0)
        self.assertEqual(dm["false_negatives"], 0)
        self.assertEqual(dm["true_negatives"], 6)
        self.assertEqual(dm["precision_bps"], 10000)
        self.assertEqual(dm["recall_bps"], 10000)
        self.assertTrue(dm["sybil_clique_detected_exact"])
        self.assertTrue(dm["delayed_copiers_detected_exact"])
        self.assertEqual(dm["copier_lag_map"], {"val_copier_lag1_09": 1, "val_copier_lag2_10": 2, "val_copier_rank_11": 1})
        self.assertEqual(dm["copier_mode_map"]["val_copier_rank_11"], "rank_preserving_spearman")

        em = core["emission_defense"]
        self.assertGreater(em["unprotected_attacker_validator_dividends_rao"], 1_000_000_000)
        self.assertEqual(em["protected_attacker_validator_dividends_rao"], 0)
        self.assertEqual(em["protected_cartel_miner_emissions_rao"], 0)
        self.assertEqual(em["protected_conservation_drift_rao"], 0)
        self.assertEqual(em["protected_honest_validator_dividends_rao"], 16_400_000_000)
        self.assertEqual(em["protected_honest_miner_emissions_rao"], 16_400_000_000)
        self.assertTrue(em["defended_zero_attacker_capture"])

    def test_06_crv3_committed_report_verification_and_tamper_rejection(self) -> None:
        committed = crv3_mod.load_strict_json_file(COMMITTED_CRV3_JSON, label="committed_crv3")
        self.assertEqual(committed["deterministic_core_sha256"], PINNED_CRV3_CORE_SHA256)
        ver = crv3_mod.verify_committed_crv3_report(COMMITTED_CRV3_JSON)
        self.assertTrue(ver["verified"])

        with tempfile.TemporaryDirectory(prefix="v27_crv3_tamper_") as td:
            bad_p = pathlib.Path(td) / "tampered_crv3.json"
            mut = copy.deepcopy(committed)
            mut["deterministic_core"]["detection_metrics"]["false_positives"] = 1
            bad_p.write_text(json.dumps(mut, indent=2, sort_keys=True) + "\n", encoding="ascii")
            proc = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", str(TOOLS_DIR / "verisubnet_v27_crv3_collusion_detector.py"), "--verify-report", str(bad_p)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("tampered", proc.stderr.lower())

    def test_07_crv3_clean_honest_matrix_zero_false_positives_via_audit_matrix_cli(self) -> None:
        # Construct an all-honest 6-validator x 12-tempo x 16-miner matrix -> must yield 0 findings
        n_vals, n_miners, n_tempos = 6, 16, 12
        hist: List[List[List[int]]] = []
        for t in range(n_tempos):
            base = [10_000 + (crv3_mod._det_u32(f"clean|t={t}|m={m}") % 45_000) for m in range(n_miners)]
            mat = []
            for v in range(n_vals):
                row = [
                    max(1_000, min(65_535, base[m] + ((crv3_mod._det_u32(f"cj|t={t}|v={v}|m={m}") % 20_000) - 10_000)))
                    for m in range(n_miners)
                ]
                mat.append(crv3_mod._normalize_u16_row(row))
            hist.append(mat)

        payload = {
            "validator_ids": [f"honest_{i}" for i in range(n_vals)],
            "validator_stakes_rao": [10_000 * crv3_mod.RAO_PER_TAO] * n_vals,
            "weight_history": hist,
        }
        with tempfile.TemporaryDirectory(prefix="v27_clean_mat_") as td:
            mat_p = pathlib.Path(td) / "clean_matrix.json"
            mat_p.write_text(json.dumps(payload) + "\n", encoding="ascii")
            proc = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", str(TOOLS_DIR / "verisubnet_v27_crv3_collusion_detector.py"), "--audit-matrix", str(mat_p)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["analysis"]["flagged_validator_ids"], [])
            self.assertEqual(out["analysis"]["findings"], [])

    def test_08_sarif_v27_12rule_committed_finney_53_findings_and_live_parity(self) -> None:
        raw_txt = sarif27_mod.read_regular_file_text(COMMITTED_SARIF_V27, label="committed_v27_sarif")
        self.assertEqual(hashlib.sha256(raw_txt.encode("ascii")).hexdigest(), PINNED_FINNEY_V27_SARIF_SHA256)
        doc = sarif27_mod.strict_json_loads(raw_txt, label="committed_v27_sarif")
        ok, errs = sarif27_mod.validate_sarif_v2_1_0(doc)
        self.assertTrue(ok, msg=f"SARIF v27 errors: {errs}")
        summ = sarif27_mod.summarize_sarif(doc)
        self.assertEqual(summ["rules_count"], 12)
        self.assertEqual(summ["results_count"], 53)
        self.assertEqual(
            summ["by_rule"],
            {
                "VS-YUMA-001": 9,
                "VS-YUMA-002": 6,
                "VS-YUMA-003": 10,
                "VS-YUMA-004": 16,
                "VS-DTAO-001": 5,
                "VS-DTAO-002": 7,
            },
        )
        self.assertEqual(summ["by_severity"], {"CRITICAL": 16, "HIGH": 21, "MODERATE": 16, "LOW": 0})
        self.assertEqual(summ["by_level"], {"error": 27, "warning": 26, "note": 0})

        finney_snap = _find_optional_finney_snapshot()
        if finney_snap is not None:
            raw_fin = sarif27_mod.read_regular_file_text(finney_snap, label="finney_snap")
            fin_doc = sarif27_mod.strict_json_loads(raw_fin, label="finney_snap")
            rebuilt = sarif27_mod.export_to_sarif_v2_1_0(
                fin_doc,
                artifact_uri="artifacts/live_opentensor_yuma_audit_snapshot.json",
                raw_source_text=raw_fin,
            )
            rebuilt_txt = json.dumps(rebuilt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
            self.assertEqual(hashlib.sha256(rebuilt_txt.encode("ascii")).hexdigest(), PINNED_FINNEY_V27_SARIF_SHA256)

    def test_09_sarif_v27_multi_report_export_merge_and_tamper_matrix(self) -> None:
        # 1. Export dTAO report + CRv3 report merged into unified 12-rule SARIF (12 dTAO + 4 CRv3 = 16 results)
        merged = sarif27_mod.export_to_sarif_v2_1_0(
            self.cached_dtao,
            artifact_uri="benchmarks/verisubnet_v27_dtao_amm_audit_report.json",
            extra_docs=[(self.cached_crv3, "benchmarks/verisubnet_v27_crv3_collusion_report.json")],
        )
        ok_m, errs_m = sarif27_mod.validate_sarif_v2_1_0(merged)
        self.assertTrue(ok_m, msg=errs_m)
        ms = sarif27_mod.summarize_sarif(merged)
        self.assertEqual(ms["rules_count"], 12)
        self.assertEqual(ms["results_count"], 16)
        self.assertEqual(ms["by_rule"], {"VS-DTAO-001": 5, "VS-DTAO-002": 7, "VS-CRV3-002": 3, "VS-CRV3-003": 1})

        # 2. Tampered dTAO report breaching attack 1/2/3/4 emits extra breach findings
        bad_dtao = copy.deepcopy(self.cached_dtao)
        bad_dtao["deterministic_core"]["attacks"]["attack_1_dust_swap_rounding_drain_1000_trades"]["exact_floor_rounding_leak_rao"] = 5
        bad_dtao["deterministic_core"]["attacks"]["attack_2_sandwich_mev_frontrun_100_tempos"]["defended_zero_mev_extraction"] = False
        bad_sarif = sarif27_mod.export_to_sarif_v2_1_0(bad_dtao, artifact_uri="bad_dtao.json")
        self.assertEqual(len(bad_sarif["runs"][0]["results"]), 14)

        # 3. Structural tamper on committed 12-rule SARIF fails closed rc=2
        base = sarif27_mod.strict_json_loads(
            sarif27_mod.read_regular_file_text(COMMITTED_SARIF_V27, label="base27"), label="base27"
        )
        mut = copy.deepcopy(base)
        mut["runs"][0]["results"][-1]["ruleIndex"] = 0
        ok_b, errs_b = sarif27_mod.validate_sarif_v2_1_0(mut)
        self.assertFalse(ok_b)
        self.assertTrue(len(errs_b) > 0)

    def test_10_action_yml_v27_live_e2e_all_modes_and_15_adversarial_negatives(self) -> None:
        raw = sarif27_mod.read_regular_file_text(ACTION_YML, label="action.yml")
        blocks = _extract_action_run_blocks(raw)
        self.assertEqual(len(blocks), 1)
        script = blocks[0]
        self.assertNotIn("${{", script)
        self.assertNotIn("}}", script)
        self.assertIsNone(re.search(r"\beval\b", script))

        with tempfile.TemporaryDirectory(prefix="v27_act_e2e_") as td:
            td_p = pathlib.Path(td)
            sh_p = td_p / "run_action.sh"
            sh_p.write_text(script, encoding="ascii")
            proc_syn = subprocess.run(["bash", "-n", str(sh_p)], capture_output=True, text=True, check=False)
            self.assertEqual(proc_syn.returncode, 0, msg=proc_syn.stderr)

            work_dir = td_p / "workspace"
            work_dir.mkdir()
            gh_out = td_p / "github_output.txt"
            gh_out.write_text("", encoding="ascii")

            def _run(overrides: Dict[str, str]) -> subprocess.CompletedProcess[str]:
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "VERISUBNET_ACTION_PATH": str(STAGE_ROOT),
                    "VERISUBNET_PYTHON_BIN": sys.executable,
                    "GITHUB_OUTPUT": str(gh_out),
                    "INPUT_MODE": "all",
                    "INPUT_AUDIT_INPUT": "",
                    "INPUT_SARIF_OUTPUT": "out_v27.sarif.json",
                    "INPUT_SARIF_VERSION": "auto",
                    "INPUT_STRESS_REPORT_OUTPUT": "stress_v26.json",
                    "INPUT_DTAO_REPORT_OUTPUT": "dtao_v27.json",
                    "INPUT_CRV3_REPORT_OUTPUT": "crv3_v27.json",
                    "INPUT_VERIFY_COMMITTED_STRESS": "true",
                    "INPUT_VERIFY_COMMITTED_V27": "true",
                    "INPUT_FAIL_ON": "none",
                    "INPUT_ARTIFACT_URI": "",
                }
                env.update(overrides)
                return subprocess.run(["bash", str(sh_p)], cwd=str(work_dir), env=env, capture_output=True, text=True, check=False)

            # 1. Full mode=all positive E2E (runs V2.6 stress + V2.7 dTAO + V2.7 CRv3 + V2.7 12-rule SARIF!)
            p_all = _run({"INPUT_MODE": "all", "INPUT_FAIL_ON": "none"})
            self.assertEqual(p_all.returncode, 0, msg=f"stdout={p_all.stdout}\nstderr={p_all.stderr}")
            self.assertTrue((work_dir / "out_v27.sarif.json").is_file())
            self.assertTrue((work_dir / "stress_v26.json").is_file())
            self.assertTrue((work_dir / "dtao_v27.json").is_file())
            self.assertTrue((work_dir / "crv3_v27.json").is_file())
            sarif_out_doc = json.loads((work_dir / "out_v27.sarif.json").read_text(encoding="ascii"))
            self.assertEqual(len(sarif_out_doc["runs"][0]["tool"]["driver"]["rules"]), 12)
            self.assertEqual(len(sarif_out_doc["runs"][0]["results"]), 53)
            dtao_out_doc = json.loads((work_dir / "dtao_v27.json").read_text(encoding="ascii"))
            self.assertTrue(dtao_out_doc["verified"])
            crv3_out_doc = json.loads((work_dir / "crv3_v27.json").read_text(encoding="ascii"))
            self.assertTrue(crv3_out_doc["verified"])
            gh_txt = gh_out.read_text(encoding="ascii")
            self.assertIn("dtao-report-file=dtao_v27.json", gh_txt)
            self.assertIn("crv3-report-file=crv3_v27.json", gh_txt)

            # 2. mode=v27 with fail-on=critical -> rc=1 (16 CRITICAL findings in Finney 12-rule SARIF)
            p_v27_crit = _run({"INPUT_MODE": "v27", "INPUT_FAIL_ON": "critical", "INPUT_SARIF_OUTPUT": "gate_v27.sarif.json"})
            self.assertEqual(p_v27_crit.returncode, 1, msg=p_v27_crit.stderr)

            # 3. 15 Adversarial Bash Negatives -> ALL rc=2, ZERO injection!
            pwn = td_p / "pwned_v27"
            sym_real = td_p / "keep.json"
            sym_real.write_text("INTACT\n", encoding="ascii")
            sym_dtao = work_dir / "sym_dtao.json"
            os.symlink(str(sym_real), str(sym_dtao))

            neg_cases: List[Tuple[str, Dict[str, str]]] = [
                ("cmd_sub_dtao", {"INPUT_MODE": "dtao", "INPUT_DTAO_REPORT_OUTPUT": f"$(touch {pwn}).json"}),
                ("cmd_sub_crv3", {"INPUT_MODE": "crv3", "INPUT_CRV3_REPORT_OUTPUT": f"$(touch {pwn}).json"}),
                ("invalid_mode", {"INPUT_MODE": "v27;id"}),
                ("invalid_sarif_ver", {"INPUT_SARIF_VERSION": "v99"}),
                ("invalid_verify_v27", {"INPUT_VERIFY_COMMITTED_V27": "1"}),
                ("invalid_fail_on", {"INPUT_FAIL_ON": "critical|id"}),
                ("traversal_dtao", {"INPUT_MODE": "dtao", "INPUT_DTAO_REPORT_OUTPUT": "../escape.json"}),
                ("traversal_crv3", {"INPUT_MODE": "crv3", "INPUT_CRV3_REPORT_OUTPUT": "../escape.json"}),
                ("abs_dtao", {"INPUT_MODE": "dtao", "INPUT_DTAO_REPORT_OUTPUT": "/tmp/abs_dtao.json"}),
                ("abs_crv3", {"INPUT_MODE": "crv3", "INPUT_CRV3_REPORT_OUTPUT": "/tmp/abs_crv3.json"}),
                ("sensitive_token_dtao", {"INPUT_MODE": "dtao", "INPUT_DTAO_REPORT_OUTPUT": "token_dtao.json"}),
                ("sensitive_secret_crv3", {"INPUT_MODE": "crv3", "INPUT_CRV3_REPORT_OUTPUT": "secret_crv3.json"}),
                ("sensitive_passwd_sarif", {"INPUT_MODE": "v27", "INPUT_SARIF_OUTPUT": "passwd.sarif.json"}),
                ("symlink_dtao", {"INPUT_MODE": "dtao", "INPUT_DTAO_REPORT_OUTPUT": "sym_dtao.json"}),
                ("newline_crv3", {"INPUT_MODE": "crv3", "INPUT_CRV3_REPORT_OUTPUT": "ok.json\nid"}),
            ]
            for lbl, ov in neg_cases:
                r = _run(ov)
                self.assertEqual(r.returncode, 2, msg=f"case {lbl} returned rc={r.returncode}")
                self.assertFalse(pwn.exists(), msg=f"injection triggered on {lbl}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "INTACT\n")

    def test_11_all_3_v27_clis_restricted_tokens_traversal_symlink_and_stage_lock(self) -> None:
        dtao_cli = str(TOOLS_DIR / "verisubnet_v27_dtao_amm_auditor.py")
        crv3_cli = str(TOOLS_DIR / "verisubnet_v27_crv3_collusion_detector.py")
        sarif_cli = str(TOOLS_DIR / "verisubnet_v27_sarif_exporter.py")

        with tempfile.TemporaryDirectory(prefix="v27_sec_") as td:
            td_p = pathlib.Path(td)
            for tok in ("kaggle", "token", "secret", "key", "env", "cred", "passwd"):
                for bad_out in (td_p / f"out_{tok}.json", td_p / f"dir_{tok}" / "out.json"):
                    for cmd in (
                        [dtao_cli, "--run-bench", "--out-json", str(bad_out)],
                        [crv3_cli, "--run-bench", "--out-json", str(bad_out)],
                        [sarif_cli, "--input", str(COMMITTED_SARIF_V27), "--out-sarif", str(bad_out)],
                    ):
                        r = subprocess.run([sys.executable, "-O", "-B", "-W", "error", *cmd], capture_output=True, text=True, check=False)
                        self.assertEqual(r.returncode, 2, msg=f"CLI allowed restricted path {bad_out}: {cmd}")
                        self.assertFalse(bad_out.exists())

            sym_real = td_p / "safe.json"
            sym_real.write_text("SAFE\n", encoding="ascii")
            sym_p = td_p / "sym.json"
            os.symlink(str(sym_real), str(sym_p))

            bad_cmds = [
                [dtao_cli],
                [crv3_cli],
                [sarif_cli],
                [dtao_cli, "--run-bench", "--run-bench"],
                [crv3_cli, "--run-bench", "--run-bench"],
                [sarif_cli, "--validate-sarif", str(COMMITTED_SARIF_V27), "--validate-sarif", str(COMMITTED_SARIF_V27)],
                [dtao_cli, "--run-bench", "--out-json", str(td_p / ".." / "esc.json")],
                [crv3_cli, "--run-bench", "--out-json", str(td_p / ".." / "esc.json")],
                [sarif_cli, "--input", str(COMMITTED_SARIF_V27), "--out-sarif", str(td_p / ".." / "esc.json")],
                [dtao_cli, "--run-bench", "--out-json", str(sym_p)],
                [crv3_cli, "--run-bench", "--out-json", str(sym_p)],
                [sarif_cli, "--input", str(COMMITTED_SARIF_V27), "--out-sarif", str(sym_p)],
                [dtao_cli, "--run-bench", "--out-json", str(STAGE_ROOT / "bad.json")],
                [crv3_cli, "--run-bench", "--out-json", str(STAGE_ROOT / "bad.json")],
                [sarif_cli, "--input", str(COMMITTED_SARIF_V27), "--out-sarif", str(STAGE_ROOT / "bad.json")],
            ]
            for cmd in bad_cmds:
                r = subprocess.run([sys.executable, "-O", "-B", "-W", "error", *cmd], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2, msg=f"expected rc=2 for {cmd}, got {r.returncode}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "SAFE\n")

    def test_12_verbatim_7_sealed_v26_pins_and_zero_overlay_collisions(self) -> None:
        # Zero collisions with #358 (README.md, docs/, deck/, media/, scripts/), #360 (media/, scripts/), or .github/
        for forbidden in (".github", "README.md", "docs", "deck", "media", "scripts"):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"forbidden overlay collision path: {forbidden}")

        # Exact 7/7 verbatim V2.6 SHA-256 pins
        for rel, exp_sha in sorted(VERBATIM_V26_PINS.items()):
            fp = STAGE_ROOT / rel
            self.assertTrue(fp.is_file(), msg=f"missing pinned V2.6 file: {rel}")
            actual = hashlib.sha256(fp.read_bytes()).hexdigest()
            self.assertEqual(actual, exp_sha, msg=f"V2.6 verbatim drift on {rel}")

    def test_13_hygiene_ast_stdlib_only_readme_anchors_and_zero_opsec_jargon(self) -> None:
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
            if f.name in ("README_V27_DTAO_CRV3_AND_CI.md", "README_V26_STRESS_AND_CI.md", "action.yml") or f.parent == BENCH_DIR:
                self.assertIsNone(jargon_rx.search(txt), msg=f"internal jargon found in public file {f.name}")
                for pname, rx in dtao_mod.OPSEC_OUTPUT_PATTERNS:
                    self.assertIsNone(rx.search(txt), msg=f"OPSEC hit {pname} in {f.name}")

        readme_txt = README_V27.read_text(encoding="ascii")
        for rule in sarif27_mod.SARIF_RULES_V27:
            self.assertIn(f"#### {rule['id']}", readme_txt)
        for req_url in (
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "deck/verisubnet_v26_hackquest_pitch_deck.pdf",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
        ):
            self.assertIn(req_url, readme_txt)

    def test_14_sha256sums_manifest_complete_and_verified(self) -> None:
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

        self.assertEqual(ordered_paths, sorted(ordered_paths))
        disk_files = sorted(
            f.relative_to(STAGE_ROOT).as_posix()
            for f in STAGE_ROOT.rglob("*")
            if f.is_file() and f.name != "SHA256SUMS.txt"
        )
        self.assertEqual(ordered_paths, disk_files)
        for rel, exp_sha in entries.items():
            actual = hashlib.sha256((STAGE_ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, exp_sha, msg=f"SHA-256 mismatch for {rel}")


if __name__ == "__main__":
    unittest.main(verbosity=2)

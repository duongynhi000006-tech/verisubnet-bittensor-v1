#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Comprehensive Unit & Adversarial Security Test Suite for VeriSubnet V2.8:
  - Multi-block Finney Mainnet Delta (#9,800,186 -> #9,803,883, +3,697 blocks)
    exact integer rao/bps/e6 verification (SN9 iota VS-YUMA-009, SN18 Zeus &
    SN51 lium.io VS-DTAO-003) + live two-snapshot --audit-delta bit-exact parity
  - Synthetic multi-block delta edge cases (0-FP calm window, Nakamoto-50 drop,
    non-increasing block fail-closed rc=2)
  - Deterministic Block-Level dTAO MEV-Sandwich & Slippage-Cap Replay across
    all 16 real Finney Block #9,803,883 pools (256 adversarial + 256 two-sided
    honest trades, P0/P1/P2/P3 comparison, 0 rao MEV under P3, 100% honest
    liveness, 100% k_after >= k_before monotonicity)
  - Committed V2.8 report verification + 1-rao tamper rejection (rc=2)
  - Strict 14-Rule OASIS SARIF 2.1.0 Finney Block #9,803,883 + Delta parity
    (56 findings), multi-report merge, legacy SARIF upgrade & tamper matrix
  - Strict SSRF urlsplit allowlist rejecting 13/13 bypass vectors (0 network I/O)
  - Zero-injection composite GitHub Action (`action.yml`) V2.8 E2E (`full`,
    `v28`, `delta`, `sarif-version=v28`, `fail-on=critical`) + 16 live
    adversarial bash negatives (rc=2)
  - Restricted output tokens (7/7 leaf+parent), traversal, symlink, duplicate
    flags, protected system dirs & stage-root write-lock across BOTH V2.8 CLIs
  - Verbatim 15/15 sealed V2.6+V2.7 SHA-256 pins, zero overlay collisions,
    AST/stdlib hygiene, Pure-ASCII LF, OPSEC, README 14-rule anchors & SHA256SUMS
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import ast
import contextlib
import copy
import hashlib
import io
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

import verisubnet_v28_finney_delta_and_mev_replay as v28_mod
import verisubnet_v28_sarif_exporter as sarif28_mod

COMMITTED_T1_SNAP = BENCH_DIR / "finney_block_9803883_live_snapshot.json"
COMMITTED_DELTA_JSON = BENCH_DIR / "verisubnet_v28_finney_delta_mev_report.json"
COMMITTED_SARIF_V28 = BENCH_DIR / "verisubnet_v28_finney_14rule_code_scanning.sarif.json"
COMMITTED_DTAO_V27 = BENCH_DIR / "verisubnet_v27_dtao_amm_audit_report.json"
COMMITTED_CRV3_V27 = BENCH_DIR / "verisubnet_v27_crv3_collusion_report.json"
COMMITTED_SARIF_V27 = BENCH_DIR / "verisubnet_v27_finney_12rule_code_scanning.sarif.json"
ACTION_YML = STAGE_ROOT / "action.yml"
README_V28 = STAGE_ROOT / "README_V28_FINNEY_DELTA_MEV_AND_CI.md"
SHA256SUMS_FILE = STAGE_ROOT / "SHA256SUMS.txt"

PINNED_V28_CORE_SHA256 = "899cd0456c5526d872db4910c9baa6089c4f6e9bc6b544479a84007a2fb355d4"
PINNED_FINNEY_V28_SARIF_SHA256 = "0ab7e7cb6eb09b42acd7da1fb09e2860912d7bae66bdda57bf54e7f66f490187"
PINNED_T1_SNAP_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"

VERBATIM_V26_V27_PINS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "README_V26_STRESS_AND_CI.md": "5521b83bb6cb8578fa750cfae1ba4bbd58c656725abbccf4d0e14197f16a58b7",
    "README_V27_DTAO_CRV3_AND_CI.md": "d7254c6615185de8a541d6bf65456d0d1180c34f7fdbd6692f9f4def1128e80c",
    "benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json": "c8cd70d9cf71675619eb347493e062e71200c44290c7a3996a130f21de70fa89",
    "benchmarks/verisubnet_v26_finney_code_scanning.sarif.json": "b716168087533ae55921dde7429d82721f2f3293ce9c1b658c13d188c3b64fdb",
    "benchmarks/verisubnet_v27_crv3_collusion_report.json": "13b15307d38b03d8dc5c4a55f0e43975f9e799f2541a74c30024addb737e191a",
    "benchmarks/verisubnet_v27_dtao_amm_audit_report.json": "751a2052c873da1b819603dd22dc18a7161e838c07639757da794bfdef4b2c7a",
    "benchmarks/verisubnet_v27_finney_12rule_code_scanning.sarif.json": "2b2bf3c9b59c091452808273786a9d0819f78247c661096ee2a876b50a35e5ea",
    "tests/test_verisubnet_v26_stress_and_sarif.py": "9281c439c30c7f0d27f0b3fbd560c1335aa79bdc4b63eacbe3f0015fca647350",
    "tests/test_verisubnet_v27_dtao_crv3_and_sarif.py": "aa40ca9c6abbd29ef89e3ec795c04ca6c9251de6bb9d999002822e21f42399ef",
    "tools/verisubnet_v26_adversarial_stress_bench.py": "45ea5e5b916900781970ab0b163c643417bcc438c0a8d4b0d2df3b9879340cac",
    "tools/verisubnet_v26_sarif_exporter.py": "e5610f33f535dd6e33e4b5a2dd44311e0bd433728d49add62d4fa18b414873d4",
    "tools/verisubnet_v27_crv3_collusion_detector.py": "7ef89d2ba3cdd13116281a2595fe59dd16aafad8f461a8167659a19747362a43",
    "tools/verisubnet_v27_dtao_amm_auditor.py": "79038edee43afddbe0b42c937c43b6a537eacb4f7fb5fc6901971bc8dabc4988",
    "tools/verisubnet_v27_sarif_exporter.py": "5181545131a5a6c5cbe5e24bbab41485dd3236993aaadf8a9e06a3f257662640",
}

SSRF_BYPASS_VECTORS: Tuple[Tuple[str, str], ...] = (
    ("http_finney", "http://entrypoint-finney.opentensor.ai:443"),
    ("http_testnet", "http://test.finney.opentensor.ai:443"),
    ("evil_host", "https://evil.example.com:443"),
    ("suffix_spoof", "https://entrypoint-finney.opentensor.ai.evil.com:443"),
    ("ipv4_loopback", "https://127.0.0.1:443"),
    ("ipv6_loopback", "https://[::1]:443"),
    ("cloud_imds", "https://169.254.169.254/latest/meta-data/"),
    ("userinfo_at", "https://entrypoint-finney.opentensor.ai:443@evil.example.com/"),
    ("embedded_creds", "https://user:pass@test.finney.opentensor.ai:443/"),
    ("non_443_port", "https://test.finney.opentensor.ai:9944/"),
    ("query_smuggle", "https://test.finney.opentensor.ai/?next=http://127.0.0.1"),
    ("fragment_smuggle", "https://test.finney.opentensor.ai/#frag"),
    ("path_traversal", "https://test.finney.opentensor.ai/admin/../rpc"),
)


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


def _find_optional_finney_t0_snapshot() -> Optional[pathlib.Path]:
    env_p = os.environ.get("VERISUBNET_FINNEY_SNAPSHOT", "").strip()
    if env_p and os.path.isfile(env_p):
        return pathlib.Path(env_p)
    cands = (
        STAGE_ROOT / "artifacts" / "live_opentensor_yuma_audit_snapshot.json",
        STAGE_ROOT.parent
        / "bittensor_verisubnet_v22_live_yuma_scanner_stage"
        / "artifacts"
        / "live_opentensor_yuma_audit_snapshot.json",
        STAGE_ROOT.parent
        / "bittensor_verisubnet_v23_live_subtensor_cli_stage"
        / "artifacts"
        / "live_opentensor_yuma_audit_snapshot.json",
        pathlib.Path("/work/v22/artifacts/live_opentensor_yuma_audit_snapshot.json"),
    )
    for c in cands:
        if c.is_file():
            return c
    return None


class TestVeriSubnetV28FinneyDeltaMevAndSarif(unittest.TestCase):
    cached_v28: Dict[str, Any] = {}

    @classmethod
    def setUpClass(cls) -> None:
        cls.cached_v28 = v28_mod.run_v28_finney_delta_and_mev_report()

    def test_01_multiblock_finney_delta_exact_rao_and_standout_alerts(self) -> None:
        res = self.cached_v28
        self.assertEqual(res["schema"], v28_mod.REPORT_SCHEMA)
        self.assertEqual(res["deterministic_core_sha256"], PINNED_V28_CORE_SHA256)
        core = res["deterministic_core"]
        self.assertTrue(core["all_invariants_passed"])

        md = core["multiblock_finney_delta"]
        self.assertEqual(md["block_t0"], 9_800_186)
        self.assertEqual(md["block_t1"], 9_803_883)
        self.assertEqual(md["delta_blocks"], 3_697)
        self.assertEqual(md["subnets_compared"], 16)
        self.assertEqual(md["total_tao_delta_rao"], 7_423_294_667_539)
        self.assertEqual(md["summary_counts"]["vs_dtao_003_velocity_alerts"], 2)
        self.assertEqual(md["summary_counts"]["vs_yuma_009_concentration_surges"], 1)
        self.assertEqual(md["summary_counts"]["total_delta_findings"], 3)

        by_nid = {s["netuid"]: s for s in md["subnets"]}
        self.assertEqual(by_nid[9]["top1_share_delta_bps"], 392)
        self.assertEqual(by_nid[9]["top1_majority_headroom_t1_bps"], 96)
        self.assertTrue(by_nid[9]["flags"]["vs_yuma_009_top1_surge"])
        self.assertEqual(by_nid[18]["tao_pool_delta_bps"], -101)
        self.assertEqual(by_nid[18]["spot_price_delta_bps"], -196)
        self.assertTrue(by_nid[18]["flags"]["vs_dtao_003_reserve_drain"])
        self.assertEqual(by_nid[51]["alpha_overhang_delta_bps"], 1507)
        self.assertEqual(by_nid[51]["spot_price_delta_bps"], 748)
        self.assertTrue(by_nid[51]["flags"]["vs_dtao_003_overhang_surge"])

        disc = core["honest_scope_disclosure"]
        self.assertFalse(disc["live_testnet_netuid_registered"])
        self.assertFalse(disc["live_mainnet_tao_claimed"])
        self.assertFalse(disc["onchain_extrinsics_broadcast"])
        self.assertEqual(disc["fabricated_tx_hashes"], 0)
        self.assertEqual(disc["paid_gpu_usd"], 0.0)

    def test_02_committed_t1_snapshot_pin_and_live_two_snapshot_audit_delta_parity(self) -> None:
        self.assertTrue(COMMITTED_T1_SNAP.is_file())
        t1_sha = hashlib.sha256(COMMITTED_T1_SNAP.read_bytes()).hexdigest()
        self.assertEqual(t1_sha, PINNED_T1_SNAP_SHA256)

        t0_snap = _find_optional_finney_t0_snapshot()
        if t0_snap is not None:
            proc = subprocess.run(
                [
                    sys.executable, "-O", "-B", "-W", "error",
                    str(TOOLS_DIR / "verisubnet_v28_finney_delta_and_mev_replay.py"),
                    "--audit-delta", str(t0_snap), str(COMMITTED_T1_SNAP), "--quiet",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["deterministic_core_sha256"], PINNED_V28_CORE_SHA256)

    def test_03_synthetic_delta_zero_fp_calm_window_nakamoto_drop_and_block_order_guard(self) -> None:
        t0 = v28_mod._default_t0_snapshot_doc()
        # 1. Calm zero-drift window (+500 blocks, identical reserves/weights) -> 0 findings
        t1_calm = copy.deepcopy(t0)
        t1_calm["block_number"] = t0["block_number"] + 500
        t1_calm["block_hash"] = "0x" + "1" * 64
        calm = v28_mod.compute_multiblock_finney_delta(t0, t1_calm)
        self.assertEqual(calm["summary_counts"]["total_delta_findings"], 0)
        self.assertEqual(calm["findings"], [])

        # 2. Synthetic Nakamoto-50 drop (2 -> 1) + severe -600 bps reserve drain on SN9 -> fires both rules
        t1_shock = copy.deepcopy(t1_calm)
        for sn in t1_shock["scanned_subnets"]:
            if sn["netuid"] == 9:
                sn["subnet_tao_pool_rao"] = (sn["subnet_tao_pool_rao"] * 94) // 100
                sn["stake_weight_nonzero_u16"] = [40_000, 15_000, 5_000]
        shock = v28_mod.compute_multiblock_finney_delta(t0, t1_shock)
        sn9_rules = {f["rule_id"] for f in shock["findings"] if f["netuid"] == 9}
        self.assertEqual(sn9_rules, {"VS-DTAO-003", "VS-YUMA-009"})

        # 3. Non-increasing block_t1 <= block_t0 fails closed
        with self.assertRaises(v28_mod.FinneyDeltaMevError):
            v28_mod.compute_multiblock_finney_delta(t0, t0)

    def test_04_mev_sandwich_16subnet_replay_4_policies_zero_mev_and_100pct_liveness(self) -> None:
        mev = self.cached_v28["deterministic_core"]["mev_sandwich_defense_replay"]
        self.assertEqual(mev["subnets_replayed"], 16)
        self.assertEqual(mev["blocks_per_subnet"], 16)
        self.assertEqual(mev["total_adversarial_sandwiches_replayed"], 256)
        self.assertEqual(mev["total_honest_trades_replayed"], 256)

        pt = mev["policy_comparison_totals"]
        self.assertEqual(pt["p0_unprotected_mev_extracted_rao"], 4_177_461_524_293)
        self.assertEqual(pt["p1_adaptive_slippage_mev_extracted_rao"], 0)
        self.assertEqual(pt["p1_adaptive_slippage_reduction_bps"], 10_000)
        self.assertGreaterEqual(pt["p2_dynamic_fee_reduction_bps"], 9_800)
        self.assertGreater(pt["p2_lp_fees_captured_rao"], 7_000 * v28_mod.RAO_PER_TAO)
        self.assertEqual(pt["p3_combined_mev_extracted_rao"], 0)
        self.assertEqual(pt["p3_combined_mev_prevented_rao"], pt["p0_unprotected_mev_extracted_rao"])
        self.assertEqual(pt["p3_combined_reduction_bps"], 10_000)
        self.assertEqual(pt["p3_profitable_sandwiches_remaining"], 0)
        self.assertEqual(pt["p3_honest_trades_executed"], 256)
        self.assertEqual(pt["p3_honest_liveness_bps"], 10_000)
        self.assertGreater(pt["p3_lp_fees_captured_rao"], 1_000 * v28_mod.RAO_PER_TAO)
        self.assertTrue(pt["all_k_monotonic"])
        self.assertTrue(pt["defended_zero_mev_and_full_liveness"])

        # Verify BOTH TWAP and Adaptive Slippage layers genuinely fired across real pools
        tot_slip_blocks = sum(s["p3_sandwiches_blocked_slippage"] for s in mev["subnets"])
        tot_twap_blocks = sum(s["p3_sandwiches_blocked_twap"] for s in mev["subnets"])
        self.assertGreater(tot_slip_blocks, 0)
        self.assertGreater(tot_twap_blocks, 0)
        self.assertEqual(tot_slip_blocks + tot_twap_blocks, 256)
        for s in mev["subnets"]:
            self.assertEqual(s["p3_mev_extracted_rao"], 0)
            self.assertEqual(s["p3_honest_liveness_bps"], 10_000)
            self.assertTrue(s["k_monotonic_all_policies"])

    def test_05_committed_v28_report_verification_and_1rao_tamper_rejection(self) -> None:
        committed = v28_mod.load_strict_json_file(COMMITTED_DELTA_JSON, label="committed_v28")
        self.assertEqual(committed["deterministic_core_sha256"], PINNED_V28_CORE_SHA256)
        ver = v28_mod.verify_committed_v28_report(COMMITTED_DELTA_JSON)
        self.assertTrue(ver["verified"])

        with tempfile.TemporaryDirectory(prefix="v28_tamper_") as td:
            bad_p = pathlib.Path(td) / "tampered_v28.json"
            mut = copy.deepcopy(committed)
            mut["deterministic_core"]["mev_sandwich_defense_replay"]["policy_comparison_totals"]["p3_combined_mev_extracted_rao"] = 1
            bad_p.write_text(json.dumps(mut, indent=2, sort_keys=True) + "\n", encoding="ascii")
            proc = subprocess.run(
                [
                    sys.executable, "-O", "-B", "-W", "error",
                    str(TOOLS_DIR / "verisubnet_v28_finney_delta_and_mev_replay.py"),
                    "--verify-report", str(bad_p),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("tampered", proc.stderr.lower())

    def test_06_sarif_v28_14rule_committed_finney_56_findings_and_rebuild_parity(self) -> None:
        raw_txt = sarif28_mod.read_regular_file_text(COMMITTED_SARIF_V28, label="committed_v28_sarif")
        self.assertEqual(hashlib.sha256(raw_txt.encode("ascii")).hexdigest(), PINNED_FINNEY_V28_SARIF_SHA256)
        doc = sarif28_mod.strict_json_loads(raw_txt, label="committed_v28_sarif")
        ok, errs = sarif28_mod.validate_sarif_v2_1_0(doc)
        self.assertTrue(ok, msg=f"SARIF v28 errors: {errs}")
        summ = sarif28_mod.summarize_sarif(doc)
        self.assertEqual(summ["rules_count"], 14)
        self.assertEqual(summ["results_count"], 56)
        self.assertEqual(
            summ["by_rule"],
            {
                "VS-YUMA-001": 9,
                "VS-YUMA-002": 6,
                "VS-YUMA-003": 10,
                "VS-YUMA-004": 16,
                "VS-DTAO-001": 5,
                "VS-DTAO-002": 7,
                "VS-DTAO-003": 2,
                "VS-YUMA-009": 1,
            },
        )
        self.assertEqual(summ["by_severity"], {"CRITICAL": 16, "HIGH": 24, "MODERATE": 16, "LOW": 0})
        self.assertEqual(summ["by_level"], {"error": 30, "warning": 26, "note": 0})

        # Exact bit-for-bit rebuild via CLI from committed T1 snapshot + committed V2.8 delta report
        with tempfile.TemporaryDirectory(prefix="v28_sarif_reb_") as td:
            out_s = pathlib.Path(td) / "rebuilt_v28.sarif.json"
            p = subprocess.run(
                [
                    sys.executable, "-O", "-B", "-W", "error",
                    str(TOOLS_DIR / "verisubnet_v28_sarif_exporter.py"),
                    "--input", str(COMMITTED_T1_SNAP),
                    "--delta-report", str(COMMITTED_DELTA_JSON),
                    "--artifact-uri", "benchmarks/finney_block_9803883_live_snapshot.json",
                    "--delta-artifact-uri", "benchmarks/verisubnet_v28_finney_delta_mev_report.json",
                    "--out-sarif", str(out_s),
                    "--fail-on", "critical",
                    "--quiet",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p.returncode, 1, msg=p.stderr)
            self.assertEqual(hashlib.sha256(out_s.read_bytes()).hexdigest(), PINNED_FINNEY_V28_SARIF_SHA256)

    def test_07_sarif_v28_merge_mev_breach_legacy_upgrade_and_tamper_matrix(self) -> None:
        # 1. Merge V2.8 delta (3) + V2.7 dTAO (12) + V2.7 CRv3 (4) = 19 findings
        dtao_doc = sarif28_mod.strict_json_loads(sarif28_mod.read_regular_file_text(COMMITTED_DTAO_V27, label="dtao"), label="dtao")
        crv3_doc = sarif28_mod.strict_json_loads(sarif28_mod.read_regular_file_text(COMMITTED_CRV3_V27, label="crv3"), label="crv3")
        merged = sarif28_mod.export_to_sarif_v2_1_0(
            self.cached_v28,
            artifact_uri="benchmarks/verisubnet_v28_finney_delta_mev_report.json",
            extra_docs=[
                (dtao_doc, "benchmarks/verisubnet_v27_dtao_amm_audit_report.json", None),
                (crv3_doc, "benchmarks/verisubnet_v27_crv3_collusion_report.json", None),
            ],
        )
        ok_m, errs_m = sarif28_mod.validate_sarif_v2_1_0(merged)
        self.assertTrue(ok_m, msg=errs_m)
        ms = sarif28_mod.summarize_sarif(merged)
        self.assertEqual(ms["rules_count"], 14)
        self.assertEqual(ms["results_count"], 19)

        # 2. Tampered MEV breach emits extra VS-DTAO-003 finding (3 -> 4)
        bad_v28 = copy.deepcopy(self.cached_v28)
        bad_v28["deterministic_core"]["mev_sandwich_defense_replay"]["policy_comparison_totals"]["p3_combined_mev_extracted_rao"] = 500
        bad_v28["deterministic_core"]["mev_sandwich_defense_replay"]["policy_comparison_totals"]["defended_zero_mev_and_full_liveness"] = False
        bad_sarif = sarif28_mod.export_to_sarif_v2_1_0(bad_v28, artifact_uri="bad_v28.json")
        self.assertEqual(len(bad_sarif["runs"][0]["results"]), 4)

        # 3. Upgrade legacy V2.7 12-rule SARIF (53 findings) -> strict 14-rule V2.8 SARIF
        v27_sdoc = sarif28_mod.strict_json_loads(sarif28_mod.read_regular_file_text(COMMITTED_SARIF_V27, label="v27s"), label="v27s")
        upg = sarif28_mod.export_to_sarif_v2_1_0(v27_sdoc, artifact_uri="legacy.sarif.json")
        ok_u, errs_u = sarif28_mod.validate_sarif_v2_1_0(upg)
        self.assertTrue(ok_u, msg=errs_u)
        self.assertEqual(len(upg["runs"][0]["tool"]["driver"]["rules"]), 14)
        self.assertEqual(len(upg["runs"][0]["results"]), 53)

        # 4. Structural tamper fails closed
        base = sarif28_mod.strict_json_loads(sarif28_mod.read_regular_file_text(COMMITTED_SARIF_V28, label="b28"), label="b28")
        mut = copy.deepcopy(base)
        mut["runs"][0]["results"][-1]["ruleIndex"] = 0
        ok_b, errs_b = sarif28_mod.validate_sarif_v2_1_0(mut)
        self.assertFalse(ok_b)
        self.assertTrue(len(errs_b) > 0)

    def test_08_strict_ssrf_allowlist_13_bypass_vectors_rejected_offline(self) -> None:
        self.assertEqual(v28_mod.validate_rpc_url(v28_mod.FINNEY_RPC_URL), v28_mod.FINNEY_RPC_URL)
        self.assertEqual(v28_mod.validate_rpc_url(v28_mod.TESTNET_RPC_URL), v28_mod.TESTNET_RPC_URL)
        for lbl, bad_url in SSRF_BYPASS_VECTORS:
            with self.assertRaises(v28_mod.FinneyDeltaMevError, msg=f"SSRF vector {lbl} not rejected: {bad_url}"):
                v28_mod.validate_rpc_url(bad_url)
        # CLI --fetch-live with non-allowlisted URL fails closed rc=2 before any socket call
        p = subprocess.run(
            [
                sys.executable, "-O", "-B", "-W", "error",
                str(TOOLS_DIR / "verisubnet_v28_finney_delta_and_mev_replay.py"),
                "--fetch-live", "--rpc-url", "https://127.0.0.1:443",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p.returncode, 2)

    def test_09_action_yml_v28_live_e2e_modes_and_16_adversarial_bash_negatives(self) -> None:
        raw = sarif28_mod.read_regular_file_text(ACTION_YML, label="action.yml")
        blocks = _extract_action_run_blocks(raw)
        self.assertEqual(len(blocks), 1)
        script = blocks[0]
        self.assertNotIn("${{", script)
        self.assertNotIn("}}", script)
        self.assertIsNone(re.search(r"\beval\b", script))

        with tempfile.TemporaryDirectory(prefix="v28_act_e2e_") as td:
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
                    "INPUT_MODE": "full",
                    "INPUT_AUDIT_INPUT": "",
                    "INPUT_SARIF_OUTPUT": "out_v28.sarif.json",
                    "INPUT_SARIF_VERSION": "auto",
                    "INPUT_STRESS_REPORT_OUTPUT": "stress_v26.json",
                    "INPUT_DTAO_REPORT_OUTPUT": "dtao_v27.json",
                    "INPUT_CRV3_REPORT_OUTPUT": "crv3_v27.json",
                    "INPUT_DELTA_REPORT_OUTPUT": "delta_v28.json",
                    "INPUT_VERIFY_COMMITTED_STRESS": "true",
                    "INPUT_VERIFY_COMMITTED_V27": "true",
                    "INPUT_VERIFY_COMMITTED_V28": "true",
                    "INPUT_FAIL_ON": "none",
                    "INPUT_ARTIFACT_URI": "",
                }
                env.update(overrides)
                return subprocess.run(["bash", str(sh_p)], cwd=str(work_dir), env=env, capture_output=True, text=True, check=False)

            # 1. Full mode=full positive E2E (V2.6 stress + V2.7 dTAO + V2.7 CRv3 + V2.8 delta/MEV + 14-rule SARIF)
            p_full = _run({"INPUT_MODE": "full", "INPUT_FAIL_ON": "none"})
            self.assertEqual(p_full.returncode, 0, msg=f"stdout={p_full.stdout}\nstderr={p_full.stderr}")
            for fn in ("out_v28.sarif.json", "stress_v26.json", "dtao_v27.json", "crv3_v27.json", "delta_v28.json"):
                self.assertTrue((work_dir / fn).is_file(), msg=f"missing emitted {fn}")
            sarif_doc = json.loads((work_dir / "out_v28.sarif.json").read_text(encoding="ascii"))
            self.assertEqual(len(sarif_doc["runs"][0]["tool"]["driver"]["rules"]), 14)
            self.assertEqual(len(sarif_doc["runs"][0]["results"]), 56)
            delta_out = json.loads((work_dir / "delta_v28.json").read_text(encoding="ascii"))
            self.assertTrue(delta_out["verified"])
            self.assertEqual(delta_out["deterministic_core_sha256"], PINNED_V28_CORE_SHA256)
            self.assertIn("delta-report-file=delta_v28.json", gh_out.read_text(encoding="ascii"))

            # 2. mode=v28 with fail-on=critical -> rc=1
            p_v28_crit = _run({"INPUT_MODE": "v28", "INPUT_FAIL_ON": "critical", "INPUT_SARIF_OUTPUT": "gate_v28.sarif.json"})
            self.assertEqual(p_v28_crit.returncode, 1, msg=p_v28_crit.stderr)

            # 3. mode=delta only -> rc=0
            p_delta = _run({"INPUT_MODE": "delta", "INPUT_DELTA_REPORT_OUTPUT": "only_delta.json"})
            self.assertEqual(p_delta.returncode, 0, msg=p_delta.stderr)
            self.assertTrue((work_dir / "only_delta.json").is_file())

            # 4. 16 Adversarial Bash Negatives -> ALL rc=2, ZERO command injection!
            pwn = td_p / "pwned_v28"
            sym_real = td_p / "keep.json"
            sym_real.write_text("INTACT\n", encoding="ascii")
            sym_delta = work_dir / "sym_delta.json"
            os.symlink(str(sym_real), str(sym_delta))

            neg_cases: List[Tuple[str, Dict[str, str]]] = [
                ("cmd_sub_delta", {"INPUT_MODE": "delta", "INPUT_DELTA_REPORT_OUTPUT": f"$(touch {pwn}).json"}),
                ("cmd_sub_sarif", {"INPUT_MODE": "v28", "INPUT_SARIF_OUTPUT": f"`touch {pwn}`.sarif.json"}),
                ("invalid_mode", {"INPUT_MODE": "v28;id"}),
                ("invalid_sarif_ver", {"INPUT_SARIF_VERSION": "v99"}),
                ("invalid_verify_v28", {"INPUT_VERIFY_COMMITTED_V28": "yes"}),
                ("invalid_fail_on", {"INPUT_FAIL_ON": "critical|id"}),
                ("traversal_delta", {"INPUT_MODE": "delta", "INPUT_DELTA_REPORT_OUTPUT": "../escape.json"}),
                ("abs_delta", {"INPUT_MODE": "delta", "INPUT_DELTA_REPORT_OUTPUT": "/tmp/abs_delta.json"}),
                ("sensitive_token_delta", {"INPUT_MODE": "delta", "INPUT_DELTA_REPORT_OUTPUT": "token_delta.json"}),
                ("sensitive_secret_delta", {"INPUT_MODE": "delta", "INPUT_DELTA_REPORT_OUTPUT": "secret_delta.json"}),
                ("sensitive_kaggle_delta", {"INPUT_MODE": "delta", "INPUT_DELTA_REPORT_OUTPUT": "kaggle_delta.json"}),
                ("sensitive_passwd_sarif", {"INPUT_MODE": "v28", "INPUT_SARIF_OUTPUT": "passwd_v28.sarif.json"}),
                ("symlink_delta", {"INPUT_MODE": "delta", "INPUT_DELTA_REPORT_OUTPUT": "sym_delta.json"}),
                ("newline_delta", {"INPUT_MODE": "delta", "INPUT_DELTA_REPORT_OUTPUT": "ok.json\nid"}),
                ("traversal_artifact_uri_full", {"INPUT_MODE": "full", "INPUT_ARTIFACT_URI": "../evil.json"}),
                ("cmd_sub_artifact_uri_v28", {"INPUT_MODE": "v28", "INPUT_ARTIFACT_URI": f"$(touch {pwn}).json"}),
            ]
            for lbl, ov in neg_cases:
                r = _run(ov)
                self.assertEqual(r.returncode, 2, msg=f"case {lbl} returned rc={r.returncode}")
                self.assertFalse(pwn.exists(), msg=f"injection triggered on {lbl}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "INTACT\n")

    def test_10_both_v28_clis_restricted_tokens_traversal_symlink_and_stage_lock(self) -> None:
        delta_cli = str(TOOLS_DIR / "verisubnet_v28_finney_delta_and_mev_replay.py")
        sarif_cli = str(TOOLS_DIR / "verisubnet_v28_sarif_exporter.py")

        def _call_main(mod: Any, argv: List[str]) -> int:
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                return int(mod.main(argv))

        with tempfile.TemporaryDirectory(prefix="v28_sec_") as td:
            td_p = pathlib.Path(td)
            # Exhaustive 7/7 restricted tokens (leaf AND parent dir) across BOTH V2.8 CLIs
            for tok in ("kaggle", "token", "secret", "key", "env", "cred", "passwd"):
                for bad_out in (td_p / f"out_{tok}.json", td_p / f"dir_{tok}" / "out.json"):
                    rc1 = _call_main(v28_mod, ["--run-bench", "--out-json", str(bad_out)])
                    self.assertEqual(rc1, 2, msg=f"v28 delta CLI allowed {bad_out}")
                    self.assertFalse(bad_out.exists())
                    rc2 = _call_main(sarif28_mod, ["--input", str(COMMITTED_SARIF_V28), "--out-sarif", str(bad_out)])
                    self.assertEqual(rc2, 2, msg=f"v28 sarif CLI allowed {bad_out}")
                    self.assertFalse(bad_out.exists())

            sym_real = td_p / "safe.json"
            sym_real.write_text("SAFE\n", encoding="ascii")
            sym_p = td_p / "sym.json"
            os.symlink(str(sym_real), str(sym_p))

            inproc_bad: List[Tuple[Any, List[str]]] = [
                (v28_mod, []),
                (sarif28_mod, []),
                (v28_mod, ["--run-bench", "--run-bench"]),
                (v28_mod, ["--run-bench", "--verify-report", str(COMMITTED_DELTA_JSON)]),
                (sarif28_mod, ["--validate-sarif", str(COMMITTED_SARIF_V28), "--validate-sarif", str(COMMITTED_SARIF_V28)]),
                (sarif28_mod, ["--validate-sarif", str(COMMITTED_SARIF_V28), "--delta-report", str(COMMITTED_DELTA_JSON)]),
                (v28_mod, ["--run-bench", "--out-json", str(td_p / ".." / "esc.json")]),
                (sarif28_mod, ["--input", str(COMMITTED_SARIF_V28), "--out-sarif", str(td_p / ".." / "esc.json")]),
                (v28_mod, ["--run-bench", "--out-json", str(sym_p)]),
                (sarif28_mod, ["--input", str(COMMITTED_SARIF_V28), "--out-sarif", str(sym_p)]),
                (v28_mod, ["--run-bench", "--out-json", str(STAGE_ROOT / "bad.json")]),
                (sarif28_mod, ["--input", str(COMMITTED_SARIF_V28), "--out-sarif", str(STAGE_ROOT / "bad.json")]),
                (v28_mod, ["--run-bench", "--out-json", "/etc/bad.json"]),
                (sarif28_mod, ["--input", str(COMMITTED_SARIF_V28), "--out-sarif", "/etc/bad.json"]),
            ]
            for mod, argv in inproc_bad:
                self.assertEqual(_call_main(mod, argv), 2, msg=f"expected rc=2 for {argv}")

            # Live OS-subprocess verification across representative security vectors on BOTH CLIs
            tok_sec, tok_tkn = "secret", "token"
            sub_bad_1 = td_p / f"out_{tok_sec}.json"
            sub_bad_2 = td_p / f"out_{tok_tkn}.json"
            sub_cmds = [
                [delta_cli, "--run-bench", "--out-json", str(sub_bad_1)],
                [sarif_cli, "--input", str(COMMITTED_SARIF_V28), "--out-sarif", str(sub_bad_2)],
                [delta_cli, "--run-bench", "--out-json", str(sym_p)],
                [sarif_cli, "--input", str(COMMITTED_SARIF_V28), "--out-sarif", str(STAGE_ROOT / "bad.json")],
            ]
            for cmd in sub_cmds:
                r = subprocess.run([sys.executable, "-O", "-B", "-W", "error", *cmd], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2, msg=f"expected subprocess rc=2 for {cmd}, got {r.returncode}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "SAFE\n")

    def test_11_verbatim_15_sealed_v26_v27_pins_and_zero_overlay_collisions(self) -> None:
        for forbidden in (".github", "README.md", "docs", "deck", "media", "scripts"):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"forbidden overlay collision path: {forbidden}")
        for rel, exp_sha in sorted(VERBATIM_V26_V27_PINS.items()):
            fp = STAGE_ROOT / rel
            self.assertTrue(fp.is_file(), msg=f"missing pinned upstream file: {rel}")
            actual = hashlib.sha256(fp.read_bytes()).hexdigest()
            self.assertEqual(actual, exp_sha, msg=f"upstream verbatim drift on {rel}")

    def test_12_hygiene_ast_stdlib_readme_14_anchors_and_zero_opsec_jargon(self) -> None:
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
            if f.name in ("README_V28_FINNEY_DELTA_MEV_AND_CI.md", "README_V27_DTAO_CRV3_AND_CI.md", "README_V26_STRESS_AND_CI.md", "action.yml") or f.parent == BENCH_DIR:
                self.assertIsNone(jargon_rx.search(txt), msg=f"internal jargon found in public file {f.name}")
                for pname, rx in v28_mod.OPSEC_OUTPUT_PATTERNS:
                    self.assertIsNone(rx.search(txt), msg=f"OPSEC hit {pname} in {f.name}")

        readme_txt = README_V28.read_text(encoding="ascii")
        for rule in sarif28_mod.SARIF_RULES_V28:
            self.assertIn(f"#### {rule['id']}", readme_txt)
        for req_url in (
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "deck/verisubnet_v27_bittensor_hackathon_deck.pdf",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
        ):
            self.assertIn(req_url, readme_txt)

    def test_13_sha256sums_manifest_complete_and_verified(self) -> None:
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

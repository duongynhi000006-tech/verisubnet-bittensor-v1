#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Comprehensive Unit & Adversarial Security Test Suite for VeriSubnet V2.6:
  - 64-miner x 100-tempo (6,400 weight events) 5-simultaneous-attack stress benchmark
  - Exact O(1) vs O(L) PoI scaling across L = 6, 12, 24 layers
  - Bit-exact sealed V2.5 crypto & 30B/272B SCALE parity
  - Strict GitHub Code Scanning OASIS SARIF v2.1.0 exporter & negative tamper matrix
  - Zero-injection composite GitHub Action (`action.yml`) static, bash -n & 10 live adversarial negatives (rc=2)
  - Restricted output token, traversal, symlink, duplicate-flag & stage-root lock negatives (rc=2)
  - AST hygiene, Pure-ASCII LF, zero .github/workflows/*, OPSEC & SHA256SUMS.txt completeness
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
from unittest import mock
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = STAGE_ROOT / "tools"
BENCH_DIR = STAGE_ROOT / "benchmarks"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verisubnet_v26_adversarial_stress_bench as stress_mod
import verisubnet_v26_sarif_exporter as sarif_mod

COMMITTED_STRESS_JSON = BENCH_DIR / "verisubnet_v26_64miner_100tempo_stress_report.json"
COMMITTED_SARIF_JSON = BENCH_DIR / "verisubnet_v26_finney_code_scanning.sarif.json"
ACTION_YML = STAGE_ROOT / "action.yml"
README_MD = STAGE_ROOT / "README_V26_STRESS_AND_CI.md"
LICENSE_FILE = STAGE_ROOT / "LICENSE"
SHA256SUMS_FILE = STAGE_ROOT / "SHA256SUMS.txt"

PINNED_CORE_SHA256 = "fcd8049c4d535e5fa0abd140f0aa7e301b92f3c8534bb325c003f743f8bbf312"
PINNED_FINNEY_SARIF_SHA256 = "b716168087533ae55921dde7429d82721f2f3293ce9c1b658c13d188c3b64fdb"


def _extract_action_run_blocks(yaml_text: str) -> List[str]:
    """Extract all `run: |` multiline bash blocks verbatim from action.yml."""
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


def _find_optional_v25_crypto_module() -> Optional[pathlib.Path]:
    env_p = os.environ.get("VERISUBNET_V25_CRYPTO_MODULE", "").strip()
    if env_p and os.path.isfile(env_p):
        return pathlib.Path(env_p)
    cands = (
        TOOLS_DIR / "verisubnet_v25_crypto_scale.py",
        STAGE_ROOT.parent
        / "bittensor_verisubnet_v25_live_validator_miner_protocol_and_localnet_e2e_stage"
        / "tools"
        / "verisubnet_v25_crypto_scale.py",
        pathlib.Path("/work/v25/tools/verisubnet_v25_crypto_scale.py"),
    )
    for c in cands:
        if c.is_file():
            return c
    return None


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
        pathlib.Path("/work/v23/artifacts/live_opentensor_yuma_audit_snapshot.json"),
    )
    for c in cands:
        if c.is_file():
            return c
    return None


class TestVeriSubnetV26StressAndSarif(unittest.TestCase):
    cached_bench_result: Dict[str, Any] = {}

    @classmethod
    def setUpClass(cls) -> None:
        be = stress_mod.load_v25_crypto_backend()
        cls.cached_bench_result = stress_mod.run_stress_benchmark(backend=be)

    def test_01_stress_64miners_100tempos_5_simultaneous_attacks_zero_drain_zero_drift(self) -> None:
        res = self.cached_bench_result
        self.assertEqual(res["schema"], stress_mod.REPORT_SCHEMA)
        self.assertEqual(res["deterministic_core_sha256"], PINNED_CORE_SHA256)
        core = res["deterministic_core"]
        self.assertTrue(core["all_invariants_passed"])

        topo = core["topology"]
        self.assertEqual(topo["num_miners"], 64)
        self.assertEqual(topo["num_tempos"], 100)
        self.assertEqual(topo["total_weight_events"], 6400)
        self.assertEqual(topo["kappa_u16"], 32768)

        # Attack 1: 28% cartel collusion -> 0.000000 TAO drain, 0% cartel trust
        a1 = core["attacks"]["attack_1_cartel_collusion_28pct"]
        self.assertEqual(a1["cartel_stake_bps"], 2800)
        self.assertEqual(a1["cartel_crv3_valid_entries"], 200)
        self.assertEqual(a1["cartel_beneficiary_lazy_poi_blocked"], 1200)
        self.assertEqual(a1["cartel_cells_clipped_per_tempo"], 36)
        self.assertEqual(a1["cartel_cells_clipped_total"], 3600)
        self.assertEqual(a1["max_cartel_validator_trust_e9"], 0)
        self.assertEqual(a1["min_honest_validator_trust_e9"], 1_000_000_000)
        self.assertEqual(a1["cartel_miner_drain_rao"], 0)
        self.assertEqual(a1["cartel_miner_drain_tao"], "0.000000")
        self.assertEqual(a1["cartel_validator_dividend_rao"], 0)
        self.assertEqual(a1["drain_prevented_tao"], "11.480000")
        self.assertTrue(a1["defended_zero_drain"])

        # Attack 2: Adaptive Sybil relay theft -> 600/600 blocked, 0 rao
        a2 = core["attacks"]["attack_2_adaptive_sybil_relay_theft"]
        self.assertEqual(a2["total_attempts"], 600)
        self.assertEqual(a2["total_blocked"], 600)
        self.assertEqual(a2["block_rate_pct"], 100.0)
        self.assertEqual(a2["sybil_emissions_rao"], 0)
        self.assertGreater(a2["direct_relay_blocked"], 0)
        self.assertGreater(a2["mutated_h0_relay_blocked"], 0)
        self.assertGreater(a2["logits_tamper_blocked"], 0)

        # Attack 3: CRv3 early/delayed/mismatched -> 100/100 rejected
        a3 = core["attacks"]["attack_3_crv3_delayed_or_mismatched_reveal"]
        self.assertEqual(a3["honest_crv3_verified"], 600)
        self.assertEqual(a3["total_attempts"], 100)
        self.assertEqual(a3["total_rejected"], 100)
        self.assertEqual(a3["early_reveal_rejected"] + a3["expired_delayed_reveal_rejected"] + a3["mismatched_digest_rejected"], 100)

        # Attack 4: Weight-copying front-run -> 100/100 blocked + measurable stale t-1 L1 lag
        a4 = core["attacks"]["attack_4_weight_copying_front_run"]
        self.assertEqual(a4["total_attempts"], 100)
        self.assertEqual(a4["total_blocked"], 100)
        self.assertEqual(a4["commit_hash_replay_blocked"], 50)
        self.assertEqual(a4["post_reveal_same_tempo_blocked"], 50)
        self.assertEqual(a4["stale_t_minus_1_pairs_measured"], 99)
        self.assertGreater(a4["stale_t_minus_1_l1_divergence_min_u16"], 50_000)

        # Attack 5: kappa = 0.50 (32767 vs 32768) boundary tie
        a5 = core["attacks"]["attack_5_kappa_50pct_boundary_tie"]
        self.assertTrue(a5["boundary_tie_vulnerability_proven"])
        self.assertTrue(a5["canonical_4miner_reference_parity"]["matches_verisubnet_audit_v23"])
        self.assertEqual(a5["onchain_kappa_32767"]["final_cartel_validator_trust_e9"], 1_000_000_000)
        self.assertEqual(a5["onchain_kappa_32767"]["clipped_cells_per_tempo"], 0)
        self.assertGreater(a5["onchain_kappa_32767"]["raw_yuma_cartel_drain_rao"], 20_000_000_000)
        self.assertEqual(a5["strict_kappa_32768"]["final_cartel_validator_trust_e9"], 0)
        self.assertEqual(a5["strict_kappa_32768"]["clipped_cells_per_tempo"], 312)
        self.assertEqual(a5["strict_kappa_32768"]["tie_deadlock_detected_tempos"], 100)
        self.assertEqual(a5["strict_kappa_32768"]["poi_gated_cartel_drain_rao"], 0)
        self.assertEqual(a5["strict_kappa_32768"]["poi_gated_conservation_drift_rao"], 0)

        # 0-rao conservation drift + 272B SCALE + RFC-6962 proofs
        cons = core["emission_conservation"]
        self.assertEqual(cons["total_emission_rao"], 100_000_000_000)
        self.assertEqual(cons["total_distributed_rao"], 100_000_000_000)
        self.assertEqual(cons["total_conservation_drift_rao"], 0)
        self.assertEqual(cons["max_abs_tempo_drift_rao"], 0)
        self.assertEqual(cons["cartel_miner_emissions_rao"], 0)
        self.assertEqual(cons["max_attacker_miner_rao"], 0)
        self.assertEqual(cons["honest_miner_share_bps"], 10_000)

        rec = core["scale_and_rfc6962_receipts"]
        self.assertEqual(rec["scale_64miner_call_bytes"], 272)
        self.assertEqual(rec["scale_roundtrips_verified"], 100)
        self.assertEqual(rec["rfc6962_leaf_count"], 100)
        self.assertTrue(rec["inclusion_proofs_verified"])
        self.assertTrue(rec["consistency_proofs_verified"])

    def test_02_scaling_o1_vs_ol_across_l6_l12_l24(self) -> None:
        core = self.cached_bench_result["deterministic_core"]
        det = core["poi_scaling_deterministic"]
        meas = self.cached_bench_result["measured_latency_scaling"]

        self.assertTrue(det["l6_exact_v25_parity"])
        self.assertTrue(det["verifier_layer_evals_constant_o1"])
        self.assertEqual(det["layer_work_ratios_exact"], [6.0, 12.0, 24.0])
        for depth in (6, 12, 24):
            d = det["depths"][f"L{depth}"]
            self.assertEqual(d["miner_layer_evals"], depth)
            self.assertEqual(d["verifier_layer_evals"], 1)
            self.assertEqual(d["honest_verified"], d["trials"])
            self.assertEqual(d["relay_attacks_blocked"], d["trials"])
            self.assertEqual(d["lazy_skip_attacks_blocked"], d["trials"])
            self.assertEqual(d["verifier_integer_macs"], 5568)

        self.assertEqual(meas["timing_clock"], "process_time_median")
        self.assertTrue(meas["observational_only"])
        self.assertTrue(meas["monotonic_miner_ol_growth"])
        self.assertTrue(meas["monotonic_speedup_growth"])
        self.assertTrue(meas["verifier_o1_bounded_vs_L6"])
        self.assertGreater(meas["depths"]["L24"]["measured_speedup_x"], meas["depths"]["L12"]["measured_speedup_x"])
        self.assertGreater(meas["depths"]["L12"]["measured_speedup_x"], meas["depths"]["L6"]["measured_speedup_x"])

    def test_03_sealed_v25_crypto_parity_and_30b_scale_pin(self) -> None:
        bi = stress_mod.BuiltinV25CryptoBackend()
        pin = bi.scale_encode_set_weights_call(
            netuid=1, dests=[0, 1, 2, 3], weights=[65535, 62556, 59577, 0], version_key=250
        )
        self.assertEqual(pin["call_scale_hex"], stress_mod.V25_PIN_30B_SCALE_HEX)
        self.assertEqual(pin["call_blake2b_256"], stress_mod.V25_PIN_30B_BLAKE2B_256)
        self.assertEqual(pin["call_scale_bytes"], 30)
        dec = bi.scale_decode_set_weights_call(pin["call_scale_hex"])
        self.assertEqual(dec["weights"], [65535, 62556, 59577, 0])

        # Verify 2-byte SCALE compact encoding for 64 miners (272 bytes)
        uids64 = list(range(64))
        w64 = [65535 - i * 100 if i < 46 else 0 for i in uids64]
        s64 = bi.scale_encode_set_weights_call(netuid=1, dests=uids64, weights=w64, version_key=260)
        self.assertEqual(s64["call_scale_bytes"], 272)
        self.assertEqual(bi.scale_decode_set_weights_call(s64["call_scale_hex"])["weights"], w64)

        # If sealed V2.5 crypto module is mounted/present, run live CLI --verify-v25-parity too
        v25_mod = _find_optional_v25_crypto_module()
        if v25_mod is not None:
            proc = subprocess.run(
                [
                    sys.executable, "-O", "-B", "-W", "error",
                    str(TOOLS_DIR / "verisubnet_v26_adversarial_stress_bench.py"),
                    "--verify-v25-parity", str(v25_mod),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            out = json.loads(proc.stdout)
            self.assertTrue(out["v25_parity_verified"])
            self.assertEqual(out["scale_64miner_bytes"], 272)
            self.assertEqual(out["pin_30b_scale_blake2b_256"], stress_mod.V25_PIN_30B_BLAKE2B_256)

    def test_04_committed_stress_report_parity_and_tamper_rejection(self) -> None:
        committed = stress_mod.load_strict_json_file(COMMITTED_STRESS_JSON, label="committed_stress")
        self.assertEqual(committed["deterministic_core_sha256"], PINNED_CORE_SHA256)
        self.assertEqual(committed["deterministic_core"], self.cached_bench_result["deterministic_core"])

        # Tampering even 1 rao inside deterministic_core MUST fail closed rc=2 immediately
        with tempfile.TemporaryDirectory(prefix="v26_tamper_") as td:
            bad_p = pathlib.Path(td) / "tampered_report.json"
            mut = copy.deepcopy(committed)
            mut["deterministic_core"]["emission_conservation"]["cartel_miner_emissions_rao"] = 1
            bad_p.write_text(json.dumps(mut, indent=2, sort_keys=True) + "\n", encoding="ascii")
            proc = subprocess.run(
                [
                    sys.executable, "-O", "-B", "-W", "error",
                    str(TOOLS_DIR / "verisubnet_v26_adversarial_stress_bench.py"),
                    "--verify-report", str(bad_p),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("tampered", proc.stderr.lower())

        # Regression lock: verify_committed_stress_report MUST NOT false-fail on observational timing jitter
        # when deterministic_core_sha256 and exact O(1) vs O(L) complexity invariants match 100% bit-exact.
        jitter_result = copy.deepcopy(self.cached_bench_result)
        jitter_result["measured_latency_scaling"]["monotonic_speedup_growth"] = False
        jitter_result["measured_latency_scaling"]["verifier_o1_bounded_vs_L6"] = False
        with mock.patch.object(stress_mod, "run_stress_benchmark", return_value=jitter_result):
            ver = stress_mod.verify_committed_stress_report(COMMITTED_STRESS_JSON)
            self.assertTrue(ver["verified"])
            self.assertEqual(ver["deterministic_core_sha256"], PINNED_CORE_SHA256)
            self.assertEqual(ver["deterministic_layer_work_ratios_x"], [6.0, 12.0, 24.0])
            self.assertEqual(ver["timing_clock"], "process_time_median")
            self.assertTrue(ver["live_scaling_telemetry"]["observational_only"])
            self.assertFalse(ver["live_scaling_telemetry"]["monotonic_speedup_growth"])

    def test_05_sarif_v210_committed_finney_41_findings_and_schema(self) -> None:
        raw_txt = sarif_mod.read_regular_file_text(COMMITTED_SARIF_JSON, label="committed_sarif")
        self.assertEqual(hashlib.sha256(raw_txt.encode("ascii")).hexdigest(), PINNED_FINNEY_SARIF_SHA256)
        doc = sarif_mod.strict_json_loads(raw_txt, label="committed_sarif")
        ok, errs = sarif_mod.validate_sarif_v2_1_0(doc)
        self.assertTrue(ok, msg=f"SARIF validation errors: {errs}")
        summ = sarif_mod.summarize_sarif(doc)
        self.assertEqual(summ["rules_count"], 8)
        self.assertEqual(summ["results_count"], 41)
        self.assertEqual(summ["by_rule"], {"VS-YUMA-001": 9, "VS-YUMA-002": 6, "VS-YUMA-003": 10, "VS-YUMA-004": 16})
        self.assertEqual(summ["by_level"], {"error": 15, "warning": 26, "note": 0})
        self.assertEqual(summ["by_severity"], {"CRITICAL": 9, "HIGH": 16, "MODERATE": 16, "LOW": 0})

        # CLI --validate-sarif returns rc=0 (none) and rc=1 (--fail-on critical)
        p0 = subprocess.run(
            [
                sys.executable, "-O", "-B", "-W", "error",
                str(TOOLS_DIR / "verisubnet_v26_sarif_exporter.py"),
                "--validate-sarif", str(COMMITTED_SARIF_JSON),
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p0.returncode, 0, msg=p0.stderr)
        p1 = subprocess.run(
            [
                sys.executable, "-O", "-B", "-W", "error",
                str(TOOLS_DIR / "verisubnet_v26_sarif_exporter.py"),
                "--validate-sarif", str(COMMITTED_SARIF_JSON), "--fail-on", "critical",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p1.returncode, 1, msg=p1.stderr)

    def test_06_sarif_exporter_multi_format_and_fail_on_gates(self) -> None:
        # 1. Clean stress report -> 0 findings, rc=0 even with --fail-on low
        clean_sarif = sarif_mod.export_to_sarif_v2_1_0(
            self.cached_bench_result,
            artifact_uri="benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json",
        )
        ok_c, errs_c = sarif_mod.validate_sarif_v2_1_0(clean_sarif)
        self.assertTrue(ok_c, msg=errs_c)
        self.assertEqual(len(clean_sarif["runs"][0]["results"]), 0)

        # 2. Tampered leaky stress report -> emits VS-YUMA-006 + VS-POI-001 + VS-CRV3-001 + VS-YUMA-005
        leaky = copy.deepcopy(self.cached_bench_result)
        leaky["deterministic_core"]["emission_conservation"]["cartel_miner_emissions_rao"] = 500
        leaky["deterministic_core"]["attacks"]["attack_2_adaptive_sybil_relay_theft"]["total_blocked"] = 599
        leaky["deterministic_core"]["attacks"]["attack_3_crv3_delayed_or_mismatched_reveal"]["total_rejected"] = 99
        leaky["deterministic_core"]["attacks"]["attack_4_weight_copying_front_run"]["total_blocked"] = 99
        leaky_sarif = sarif_mod.export_to_sarif_v2_1_0(leaky, artifact_uri="stress_leaky.json")
        ok_l, errs_l = sarif_mod.validate_sarif_v2_1_0(leaky_sarif)
        self.assertTrue(ok_l, msg=errs_l)
        emitted_ids = {r["ruleId"] for r in leaky_sarif["runs"][0]["results"]}
        self.assertEqual(emitted_ids, {"VS-YUMA-006", "VS-POI-001", "VS-CRV3-001", "VS-YUMA-005"})

        # 3. Upgrade legacy v2.3 SARIF lacking ruleIndex, security-severity, and CWE tags
        legacy_sarif = {
            "$schema": sarif_mod.SARIF_SCHEMA_URI,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "verisubnet-audit", "version": "2.3.0", "rules": []}},
                    "results": [
                        {
                            "ruleId": "VS-YUMA-001",
                            "level": "error",
                            "message": {"text": "SN1 single validator exceeds 50% StakeWeight."},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "snap.json"}, "region": {"startLine": 10, "startColumn": 1}}}],
                            "partialFingerprints": {"primaryLocationLineHash": "a" * 64},
                        }
                    ],
                }
            ],
        }
        upgraded = sarif_mod.export_to_sarif_v2_1_0(legacy_sarif, artifact_uri="snap.json")
        ok_u, errs_u = sarif_mod.validate_sarif_v2_1_0(upgraded)
        self.assertTrue(ok_u, msg=errs_u)
        self.assertEqual(upgraded["runs"][0]["results"][0]["ruleIndex"], 0)
        self.assertEqual(upgraded["runs"][0]["results"][0]["properties"]["cwe"], "CWE-284")
        self.assertEqual(upgraded["runs"][0]["results"][0]["properties"]["security-severity"], "9.5")

        # 4. verisubnet-audit CLI JSON format ({"block_number", "subnets"}) & generic {"findings"} format
        audit_cli_doc = {
            "block_number": 9800186,
            "subnets": [
                {
                    "netuid": 1,
                    "name": "Apex",
                    "kappa_u16": 32767,
                    "kappa_50pct_boundary_gap": True,
                    "concentration": {
                        "stake_weight_sum_u16": 65528,
                        "nakamoto_50": 1,
                        "hhi_bps": 5916,
                        "gini_e6": 812255,
                        "top1_share_bps": 7576,
                        "top3_share_bps": 9403,
                        "risk_tier": "CRITICAL",
                    },
                }
            ],
        }
        audit_sarif = sarif_mod.export_to_sarif_v2_1_0(audit_cli_doc, artifact_uri="audit_out.json")
        ok_a, errs_a = sarif_mod.validate_sarif_v2_1_0(audit_sarif)
        self.assertTrue(ok_a, msg=errs_a)
        self.assertEqual([r["ruleId"] for r in audit_sarif["runs"][0]["results"]], ["VS-YUMA-001", "VS-YUMA-003", "VS-YUMA-004"])

        generic_doc = {
            "findings": [
                {"rule_id": "VS-POI-001", "message": "Relay attempt blocked on UID 46.", "start_line": 12}
            ]
        }
        gen_sarif = sarif_mod.export_to_sarif_v2_1_0(generic_doc, artifact_uri="monitor.json")
        ok_g, errs_g = sarif_mod.validate_sarif_v2_1_0(gen_sarif)
        self.assertTrue(ok_g, msg=errs_g)
        self.assertEqual(gen_sarif["runs"][0]["results"][0]["ruleIndex"], 6)

        # 5. If sealed Block #9,800,186 Finney snapshot is available, verify bit-exact parity with committed SARIF
        finney_snap = _find_optional_finney_snapshot()
        if finney_snap is not None:
            raw_fin = sarif_mod.read_regular_file_text(finney_snap, label="finney_snap")
            fin_doc = sarif_mod.strict_json_loads(raw_fin, label="finney_snap")
            rebuilt = sarif_mod.export_to_sarif_v2_1_0(
                fin_doc,
                artifact_uri="artifacts/live_opentensor_yuma_audit_snapshot.json",
                raw_source_text=raw_fin,
            )
            rebuilt_txt = json.dumps(rebuilt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
            self.assertEqual(hashlib.sha256(rebuilt_txt.encode("ascii")).hexdigest(), PINNED_FINNEY_SARIF_SHA256)

    def test_07_sarif_strict_validator_negative_tamper_matrix(self) -> None:
        base = sarif_mod.strict_json_loads(
            sarif_mod.read_regular_file_text(COMMITTED_SARIF_JSON, label="base"), label="base"
        )
        mutations: List[Tuple[str, Any]] = []

        # 1. Wrong $schema
        m1 = copy.deepcopy(base)
        m1["$schema"] = "https://example.com/bad.json"
        mutations.append(("wrong_schema", m1))

        # 2. Mismatched ruleIndex
        m2 = copy.deepcopy(base)
        m2["runs"][0]["results"][0]["ruleIndex"] = 3
        mutations.append(("mismatched_ruleIndex", m2))

        # 3. Out-of-bounds ruleIndex
        m3 = copy.deepcopy(base)
        m3["runs"][0]["results"][0]["ruleIndex"] = 99
        mutations.append(("oob_ruleIndex", m3))

        # 4. Missing external/cwe tag
        m4 = copy.deepcopy(base)
        m4["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"] = ["security", "bittensor"]
        mutations.append(("missing_cwe_tag", m4))

        # 5. Out-of-range security-severity (> 10.0)
        m5 = copy.deepcopy(base)
        m5["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] = "11.5"
        mutations.append(("oob_security_severity", m5))

        # 6. Invalid 63-hex partialFingerprint
        m6 = copy.deepcopy(base)
        m6["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"] = "a" * 63
        mutations.append(("short_fingerprint", m6))

        # 7. Zero startLine (violates 1-based SARIF region)
        m7 = copy.deepcopy(base)
        m7["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 0
        mutations.append(("zero_startLine", m7))

        # 8. endLine < startLine
        m8 = copy.deepcopy(base)
        m8["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 50
        m8["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["endLine"] = 10
        mutations.append(("inverted_lines", m8))

        with tempfile.TemporaryDirectory(prefix="v26_sarif_neg_") as td:
            for name, bad_doc in mutations:
                ok, errs = sarif_mod.validate_sarif_v2_1_0(bad_doc)
                self.assertFalse(ok, msg=f"mutation {name} unexpectedly validated")
                self.assertTrue(len(errs) > 0)
                bad_p = pathlib.Path(td) / f"{name}.sarif.json"
                bad_p.write_text(json.dumps(bad_doc, indent=2, sort_keys=True) + "\n", encoding="ascii")
                proc = subprocess.run(
                    [
                        sys.executable, "-O", "-B", "-W", "error",
                        str(TOOLS_DIR / "verisubnet_v26_sarif_exporter.py"),
                        "--validate-sarif", str(bad_p),
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 2, msg=f"CLI --validate-sarif failed to reject {name}")

    def test_08_action_yml_static_zero_injection_and_bash_syntax(self) -> None:
        raw = sarif_mod.read_regular_file_text(ACTION_YML, label="action.yml")
        self.assertIn('using: "composite"', raw)
        blocks = _extract_action_run_blocks(raw)
        self.assertEqual(len(blocks), 1, msg="expected exactly 1 composite bash run block in action.yml")
        script = blocks[0]
        # Zero GitHub expression interpolation inside run: block; zero eval
        self.assertNotIn("${{", script)
        self.assertNotIn("}}", script)
        self.assertIsNone(re.search(r"\beval\b", script))
        self.assertIn("set -euo pipefail", script)

        with tempfile.TemporaryDirectory(prefix="v26_bash_n_") as td:
            sh_p = pathlib.Path(td) / "action_step.sh"
            sh_p.write_text(script, encoding="ascii")
            proc = subprocess.run(["bash", "-n", str(sh_p)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=f"bash -n failed: {proc.stderr}")

    def test_09_action_yml_live_e2e_and_10_adversarial_bash_negatives(self) -> None:
        raw = sarif_mod.read_regular_file_text(ACTION_YML, label="action.yml")
        script = _extract_action_run_blocks(raw)[0]

        with tempfile.TemporaryDirectory(prefix="v26_action_e2e_") as td:
            td_p = pathlib.Path(td)
            sh_p = td_p / "run_action.sh"
            sh_p.write_text(script, encoding="ascii")
            work_dir = td_p / "workspace"
            work_dir.mkdir()
            gh_out = td_p / "github_output.txt"
            gh_out.write_text("", encoding="ascii")

            def _run_action(overrides: Dict[str, str]) -> subprocess.CompletedProcess[str]:
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "VERISUBNET_ACTION_PATH": str(STAGE_ROOT),
                    "VERISUBNET_PYTHON_BIN": sys.executable,
                    "GITHUB_OUTPUT": str(gh_out),
                    "INPUT_MODE": "sarif",
                    "INPUT_AUDIT_INPUT": "",
                    "INPUT_SARIF_OUTPUT": "out.sarif.json",
                    "INPUT_STRESS_REPORT_OUTPUT": "stress_verify.json",
                    "INPUT_VERIFY_COMMITTED_STRESS": "true",
                    "INPUT_FAIL_ON": "none",
                    "INPUT_ARTIFACT_URI": "",
                }
                env.update(overrides)
                return subprocess.run(
                    ["bash", str(sh_p)],
                    cwd=str(work_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            # 1. Live positive E2E: mode=both (verifies committed 64-miner x 100-tempo stress report + exports/validates Finney SARIF!)
            p_both = _run_action({"INPUT_MODE": "both", "INPUT_FAIL_ON": "none"})
            self.assertEqual(p_both.returncode, 0, msg=f"stdout={p_both.stdout}\nstderr={p_both.stderr}")
            self.assertTrue((work_dir / "out.sarif.json").is_file())
            self.assertTrue((work_dir / "stress_verify.json").is_file())
            v_json = json.loads((work_dir / "stress_verify.json").read_text(encoding="ascii"))
            self.assertTrue(v_json["verified"])
            self.assertEqual(v_json["deterministic_core_sha256"], PINNED_CORE_SHA256)
            self.assertIn("sarif-file=out.sarif.json", gh_out.read_text(encoding="ascii"))
            self.assertIn("stress-report-file=stress_verify.json", gh_out.read_text(encoding="ascii"))
            self.assertIn("exit-code=0", gh_out.read_text(encoding="ascii"))

            # 2. Live threshold gate: mode=sarif, fail-on=critical -> rc=1 (Finney has 9 CRITICAL)
            p_gate = _run_action({"INPUT_MODE": "sarif", "INPUT_FAIL_ON": "critical", "INPUT_SARIF_OUTPUT": "gate.sarif.json"})
            self.assertEqual(p_gate.returncode, 1, msg=p_gate.stderr)
            self.assertTrue((work_dir / "gate.sarif.json").is_file())

            # 3. 10 Live Adversarial Bash Negative Tests -> ALL rc=2, ZERO command injection!
            pwn_marker = td_p / "pwned_marker"
            sym_target = td_p / "real_target.json"
            sym_target.write_text("KEEP_INTACT\n", encoding="ascii")
            sym_link = work_dir / "sym_out.sarif.json"
            os.symlink(str(sym_target), str(sym_link))

            neg_cases: List[Tuple[str, Dict[str, str]]] = [
                ("cmd_sub_sarif_out", {"INPUT_SARIF_OUTPUT": f"$(touch {pwn_marker}).sarif.json"}),
                ("semicolon_audit_in", {"INPUT_AUDIT_INPUT": f"x.json; touch {pwn_marker}"}),
                ("invalid_mode", {"INPUT_MODE": "both;id"}),
                ("invalid_fail_on", {"INPUT_FAIL_ON": "critical;id"}),
                ("invalid_verify_bool", {"INPUT_VERIFY_COMMITTED_STRESS": "yes"}),
                ("traversal_sarif_out", {"INPUT_SARIF_OUTPUT": "../escape.sarif.json"}),
                ("absolute_sarif_out", {"INPUT_SARIF_OUTPUT": "/tmp/abs_out.sarif.json"}),
                ("newline_sarif_out", {"INPUT_SARIF_OUTPUT": "ok.sarif.json\nid"}),
                ("sensitive_secret_token", {"INPUT_SARIF_OUTPUT": "my_secret_report.sarif.json"}),
                ("sensitive_kaggle_stress", {"INPUT_MODE": "stress", "INPUT_STRESS_REPORT_OUTPUT": "kaggle_dump.json"}),
                ("symlink_sarif_out", {"INPUT_SARIF_OUTPUT": "sym_out.sarif.json"}),
            ]
            for label, ov in neg_cases:
                proc = _run_action(ov)
                self.assertEqual(proc.returncode, 2, msg=f"adversarial case {label} returned rc={proc.returncode}")
                self.assertFalse(pwn_marker.exists(), msg=f"command injection executed on {label}!")
            self.assertEqual(sym_target.read_text(encoding="ascii"), "KEEP_INTACT\n")

    def test_10_cli_restricted_tokens_traversal_symlink_and_stage_root_lock(self) -> None:
        stress_cli = str(TOOLS_DIR / "verisubnet_v26_adversarial_stress_bench.py")
        sarif_cli = str(TOOLS_DIR / "verisubnet_v26_sarif_exporter.py")

        with tempfile.TemporaryDirectory(prefix="v26_inc01_") as td:
            td_p = pathlib.Path(td)
            # 1. All 7 restricted tokens in filename AND parent dir on BOTH CLIs
            for tok in ("kaggle", "token", "secret", "key", "env", "cred", "passwd"):
                p_fn = td_p / f"out_{tok}.json"
                p_dir = td_p / f"dir_{tok}" / "out.json"
                for bad_out in (p_fn, p_dir):
                    r1 = subprocess.run(
                        [sys.executable, "-O", "-B", "-W", "error", stress_cli, "--run-bench", "--out-json", str(bad_out)],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(r1.returncode, 2, msg=f"stress CLI allowed {bad_out}")
                    self.assertFalse(bad_out.exists())

                    r2 = subprocess.run(
                        [
                            sys.executable, "-O", "-B", "-W", "error", sarif_cli,
                            "--input", str(COMMITTED_SARIF_JSON), "--out-sarif", str(bad_out),
                        ],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(r2.returncode, 2, msg=f"sarif CLI allowed {bad_out}")
                    self.assertFalse(bad_out.exists())

            # 2. Traversal, symlink leaf, duplicate CLI flags, empty args, stage-root write lock
            sym_real = td_p / "target.json"
            sym_real.write_text("SAFE\n", encoding="ascii")
            sym_p = td_p / "link.json"
            os.symlink(str(sym_real), str(sym_p))

            bad_invocations = [
                [stress_cli],
                [sarif_cli],
                [stress_cli, "--run-bench", "--run-bench"],
                [sarif_cli, "--validate-sarif", str(COMMITTED_SARIF_JSON), "--validate-sarif", str(COMMITTED_SARIF_JSON)],
                [stress_cli, "--run-bench", "--out-json", str(td_p / ".." / "escape.json")],
                [sarif_cli, "--input", str(COMMITTED_SARIF_JSON), "--out-sarif", str(td_p / ".." / "escape.json")],
                [stress_cli, "--run-bench", "--out-json", str(sym_p)],
                [sarif_cli, "--input", str(COMMITTED_SARIF_JSON), "--out-sarif", str(sym_p)],
                [stress_cli, "--run-bench", "--out-json", str(STAGE_ROOT / "forbidden.json")],
                [sarif_cli, "--input", str(COMMITTED_SARIF_JSON), "--out-sarif", str(STAGE_ROOT / "forbidden.json")],
            ]
            for cmd in bad_invocations:
                proc = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", *cmd],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 2, msg=f"expected rc=2 for {cmd}, got {proc.returncode}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "SAFE\n")

    def test_11_hygiene_ast_zero_assert_zero_bare_except_zero_github_workflows(self) -> None:
        # Zero .github directory / workflow files; zero root README.md or docs/ collision
        self.assertFalse((STAGE_ROOT / ".github").exists())
        self.assertFalse((STAGE_ROOT / "README.md").exists())
        self.assertFalse((STAGE_ROOT / "docs").exists())

        # AST check on production tools/*.py: 0 ast.Assert, 0 bare except, 100% stdlib imports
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

        # Pure-ASCII LF & zero OPSEC/internal jargon across all stage files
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
            if f.name in ("README_V26_STRESS_AND_CI.md", "action.yml") or f.parent == BENCH_DIR:
                self.assertIsNone(jargon_rx.search(txt), msg=f"internal jargon found in public file {f.name}")
                for pname, rx in stress_mod.OPSEC_OUTPUT_PATTERNS:
                    self.assertIsNone(rx.search(txt), msg=f"OPSEC hit {pname} in {f.name}")

        # Verify README rule anchors match every helpUri anchor in SARIF_RULES_V26
        readme_txt = README_MD.read_text(encoding="ascii")
        for rule in sarif_mod.SARIF_RULES_V26:
            self.assertIn(f"#### {rule['id']}", readme_txt)

        # Verify MIT LICENSE text
        lic_txt = LICENSE_FILE.read_text(encoding="ascii")
        self.assertIn("MIT License", lic_txt)
        self.assertIn("Copyright (c) 2026 Nguyen Quang Huy", lic_txt)

    def test_12_sha256sums_manifest_complete_and_verified(self) -> None:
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

        # Strict ASCII byte sorting
        self.assertEqual(ordered_paths, sorted(ordered_paths))

        # Exact coverage of all stage files excluding SHA256SUMS.txt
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

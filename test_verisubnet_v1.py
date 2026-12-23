#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V1 (Bittensor Verifiable Inference & Anti-Collusion Subnet) -- 50-Test Clean-Room Suite.

Covers:
  - 256-leaf RFC-6962 0x00/0x01 Merkle log, 6 inclusion proofs, 3 consistency proofs & tamper rejection;
  - K=6 Mersenne-prime trapdoor Proof-of-Inference (PoI) execution trace, copycat relay echo blocking,
    stolen hotkey proof rejection, timeout enforcement, and smooth logistic latency scoring;
  - Hotkey HMAC-SHA256 synapse envelope authentication, cross-subnet netuid replay & nonce replay blocking;
  - Commit-Reveal Weights v3 (CRv3) pre-reveal plaintext weight leak blocking, >=1 tempo reveal delay,
    <=2 tempo stale expiry, and salt/weight tamper rejection;
  - Subtensor Yuma Consensus fixed-point engine: stake normalization, kappa=0.50 stake-weighted quantile
    consensus threshold & weight-clipping (zeroing 28% cartel self-dealing & validator trust), Liquid Alpha
    (0.70..0.90) adaptive EMA bonds, and Hamilton exact 0-rao 18%/41%/41% TAO emission conservation;
  - 160-epoch 8-regime PoI & collusion benchmark (0.000000 TAO parasitic drain, 100.00% honest share,
    320/320 spoofs blocked) + 80-tempo Subtensor netuid=42 lifecycle (28,800 blocks, 80.00 TAO, 0-rao drift);
  - 135+-field deep tamper matrix (rc=2), 7/7 sensitive-path pre-mkdir rc=2, read-only 0o555/0o444 pre-probe,
    144-char sticky 1777 TMPDIR OUT1 == OUT2 parity, AST hygiene, OPSEC scan, and programmatic
    README.md 20/20 sibling SHA-256 + SHA256SUMS.txt 21/21 & mathematical decimal inequality audit.

100% Pure Python 3.10+ stdlib (zero assert statements, zero bare except, zero control-flow jumps in finally).
"""

import sys

sys.dont_write_bytecode = True

import ast
import copy
import decimal
import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from typing import Any, Callable, Dict, List, Set, Tuple

from verisubnet_cli import (
    DEFAULT_EXPLORER_NAME,
    DEFAULT_REPORT_NAME,
    build_complete_verisubnet_v1_bundle,
    verify_verisubnet_v1_report_dict,
)
from verisubnet_explorer import audit_explorer_html_csp
from verisubnet_merkle_log import (
    EMPTY_TREE_HASH,
    RFC6962VeriSubnetAuditLogV1,
    rfc6962_leaf_hash,
    rfc6962_node_hash,
    verify_consistency,
    verify_inclusion,
)
from verisubnet_protocol import (
    MAX_SYNAPSE_TIMEOUT_MS,
    build_signed_synapse_envelope,
    execute_honest_poi_inference,
    generate_poi_trapdoor_challenge,
    verify_and_score_poi_response,
)
from verisubnet_security import (
    DEFAULT_IMMUNITY_PERIOD_BLOCKS,
    FORBIDDEN_PATH_TOKENS,
    KAPPA_U16,
    MIN_VALIDATOR_PERMIT_STAKE_RAO,
    RAO_PER_TAO,
    U16_MAX,
    VERISUBNET_DEFAULT_NETUID,
    compute_crv3_weight_commitment,
    validate_u16_weight_vector,
    verify_crv3_pre_reveal_commit_envelope,
    verify_crv3_weight_reveal,
    verify_hotkey_synapse_envelope,
    verify_tempo_rao_emission_conservation,
    verify_uid_deregistration_immunity,
    verify_validator_stake_permit,
)
from verisubnet_subtensor_sim import VALIDATOR_STAKES_RAO_8
from verisubnet_yuma_consensus import (
    compute_stake_weighted_kappa_clip_threshold,
    run_naive_unclipped_baseline_tempo,
    run_yuma_consensus_tempo,
)

STAGE_DIR = pathlib.Path(__file__).resolve().parent
CLI_PATH = STAGE_DIR / "verisubnet_cli.py"

EXPECTED_12_STAGE_FILES: Tuple[str, ...] = (
    ".gitignore",
    "HACKQUEST_BITTENSOR_SUBMIT_COPY.md",
    "LICENSE",
    "README.md",
    "SHA256SUMS.txt",
    "slide1_verisubnet_v1_poi_crv3_architecture.svg",
    "slide2_yuma_anti_collusion_and_8regimes.svg",
    "slide3_subtensor_80_tempos_and_rfc6962_log.svg",
    "slide4_15_attacks_and_50_airgapped_tests.svg",
    "test_verisubnet_v1.py",
    "verify_verisubnet_v1_github_ready.mjs",
    "verisubnet_cli.py",
    "verisubnet_explorer.html",
    "verisubnet_explorer.py",
    "verisubnet_merkle_log.py",
    "verisubnet_protocol.py",
    "verisubnet_security.py",
    "verisubnet_subtensor_sim.py",
    "verisubnet_v1_demo_60s.mp4",
    "verisubnet_v1_demo_captions.srt",
    "verisubnet_v1_verification_report.json",
    "verisubnet_yuma_consensus.py",
)
EXPECTED_TEXT_FILES: Tuple[str, ...] = tuple(
    f for f in EXPECTED_12_STAGE_FILES if not f.endswith(".mp4")
)


def _run_cli_subproc(
    args: List[str], extra_env: Dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env is not None:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-B", str(CLI_PATH)] + list(args),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )


class VeriSubnetV1VerificationSuite(unittest.TestCase):
    REPORT_CACHE: Dict[str, Any] = {}
    EXPLORER_CACHE: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        rep, html_doc = build_complete_verisubnet_v1_bundle()
        cls.REPORT_CACHE = rep
        cls.EXPLORER_CACHE = html_doc

    # ==================== 1..6: RFC-6962 256-LEAF PROVENANCE LOG ====================

    def test_01_rfc6962_empty_and_prefix_domain_separation(self) -> None:
        self.assertEqual(len(EMPTY_TREE_HASH), 64)
        payload = b'{"netuid":42}'
        lh = rfc6962_leaf_hash(payload)
        self.assertNotEqual(lh, hashlib.sha256(payload).hexdigest())
        self.assertNotEqual(rfc6962_node_hash(lh, lh), lh)

    def test_02_rfc6962_256_leaves_and_distinct_checkpoint_roots(self) -> None:
        mk = self.REPORT_CACHE["rfc6962_provenance_merkle_log_256"]
        self.assertEqual(mk["tree_size"], 256)
        cps = mk["checkpoint_roots"]
        self.assertEqual(len({cps["size_64"], cps["size_160"], cps["size_240"], cps["size_256"]}), 4)
        self.assertEqual(cps["size_256"], mk["final_merkle_root"])

    def test_03_rfc6962_six_inclusion_proofs_valid(self) -> None:
        mk = self.REPORT_CACHE["rfc6962_provenance_merkle_log_256"]
        root = mk["final_merkle_root"]
        self.assertEqual([p["leaf_index"] for p in mk["inclusion_proofs"]], [0, 159, 160, 239, 240, 255])
        for inc in mk["inclusion_proofs"]:
            self.assertEqual(len(inc["proof"]), 8)
            self.assertTrue(
                verify_inclusion(
                    inc["leaf_hash"], inc["leaf_index"], inc["tree_size"], inc["proof"], root
                )
            )

    def test_04_rfc6962_inclusion_proof_rejects_bit_flip_and_index_shift(self) -> None:
        mk = self.REPORT_CACHE["rfc6962_provenance_merkle_log_256"]
        root = mk["final_merkle_root"]
        p0 = mk["inclusion_proofs"][0]
        bad_leaf = ("0" if p0["leaf_hash"][0] != "0" else "1") + p0["leaf_hash"][1:]
        self.assertFalse(verify_inclusion(bad_leaf, 0, 256, p0["proof"], root))
        self.assertFalse(verify_inclusion(p0["leaf_hash"], 1, 256, p0["proof"], root))
        self.assertFalse(verify_inclusion(p0["leaf_hash"], 0, 256, p0["proof"][:-1], root))

    def test_05_rfc6962_three_consistency_proofs_valid_and_tamper_rejected(self) -> None:
        mk = self.REPORT_CACHE["rfc6962_provenance_merkle_log_256"]
        for cp in mk["consistency_proofs"]:
            self.assertTrue(
                verify_consistency(
                    cp["size_a"], cp["size_b"], cp["root_a"], cp["root_b"], cp["proof"]
                )
            )
            bad_rb = ("f" if cp["root_b"][0] != "f" else "e") + cp["root_b"][1:]
            self.assertFalse(
                verify_consistency(cp["size_a"], cp["size_b"], cp["root_a"], bad_rb, cp["proof"])
            )

    def test_06_rfc6962_non_power_of_two_append_only_consistency(self) -> None:
        log = RFC6962VeriSubnetAuditLogV1()
        for i in range(23):
            log.append_record({"tempo": i})
        p9 = log.prove_inclusion(9, 23)
        self.assertTrue(verify_inclusion(p9["leaf_hash"], 9, 23, p9["proof"], p9["root_hash"]))
        cp = log.prove_consistency(9, 23)
        self.assertTrue(verify_consistency(9, 23, cp["root_a"], cp["root_b"], cp["proof"]))

    # ==================== 7..16: PROOF-OF-INFERENCE (POI), SYNAPSE AUTH & CRV3 ====================

    def test_07_poi_honest_6_step_trapdoor_execution_and_latency_curve(self) -> None:
        ch = generate_poi_trapdoor_challenge("SEED1", 42, 1, 0, "ALGEBRA_M61")
        fast_resp = execute_honest_poi_inference(ch, "miner_fast", 300)
        slow_resp = execute_honest_poi_inference(ch, "miner_slow", 3200)
        seen_p: Set[str] = set()
        s_fast = verify_and_score_poi_response(ch, fast_resp, seen_p, set())
        s_slow = verify_and_score_poi_response(ch, slow_resp, seen_p, set())
        self.assertTrue(s_fast["poi_verified"])
        self.assertGreater(s_fast["score_u16"], s_slow["score_u16"])
        self.assertLessEqual(s_fast["score_u16"], U16_MAX)

    def test_08_poi_blocks_copycat_relay_echo_and_stolen_hotkey_proof(self) -> None:
        ch = generate_poi_trapdoor_challenge("SEED2", 42, 1, 1, "RELAY_SIEGE")
        r0 = execute_honest_poi_inference(ch, "miner_0", 400)
        seen_p: Set[str] = set()
        verify_and_score_poi_response(ch, r0, seen_p, set())

        # Direct replay of exact bound proof blocked
        with self.assertRaisesRegex(ValueError, "COPYCAT_MINER_RELAY_ECHO_BLOCKED"):
            verify_and_score_poi_response(ch, r0, seen_p, set())

        # Different hotkey stealing r0's step_states & trace_chain_digest with forged bound_proof
        stolen = dict(r0)
        stolen["miner_hotkey"] = "miner_thief"
        stolen["miner_bound_proof"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "COPYCAT_MINER_STOLEN_PROOF_HOTKEY_MISMATCH"):
            verify_and_score_poi_response(ch, stolen, set(), set())

    def test_09_poi_blocks_forged_step_witness_and_broken_trace_chain(self) -> None:
        ch = generate_poi_trapdoor_challenge("SEED3", 42, 1, 2, "CODE_TRACE")
        r0 = execute_honest_poi_inference(ch, "miner_0", 450)
        bad_step = dict(r0)
        bad_step["step_states"] = list(r0["step_states"][:-1]) + [42]
        with self.assertRaisesRegex(ValueError, "POI_TRAPDOOR_WITNESS_FORGERY_AT_STEP"):
            verify_and_score_poi_response(ch, bad_step, set(), set())

        bad_chain = dict(r0)
        bad_chain["trace_chain_digest"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "POI_BROKEN_STEP_TRACE_MERKLE_CHAIN"):
            verify_and_score_poi_response(ch, bad_chain, set(), set())

    def test_10_poi_enforces_synapse_timeout_bounds(self) -> None:
        ch = generate_poi_trapdoor_challenge("SEED4", 42, 1, 3, "JSON_CSP")
        late = execute_honest_poi_inference(ch, "miner_late", MAX_SYNAPSE_TIMEOUT_MS + 1)
        with self.assertRaisesRegex(ValueError, "POI_SYNAPSE_TIMEOUT_EXCEEDED"):
            verify_and_score_poi_response(ch, late, set(), set())

    def test_11_synapse_hotkey_hmac_auth_netuid_isolation_and_nonce_anti_replay(self) -> None:
        ch = generate_poi_trapdoor_challenge("SEED5", 42, 2, 4, "ALGEBRA_M61")
        resp = execute_honest_poi_inference(ch, "miner_a", 500)
        sec_map = {"miner_a": "7" * 64}
        env = build_signed_synapse_envelope(42, "miner_a", "val_0", 101, resp, sec_map["miner_a"])
        seen_nonces: Set[Tuple[str, int]] = set()
        verify_hotkey_synapse_envelope(42, env, sec_map, seen_nonces)

        # Replay of same (hotkey, nonce) blocked
        with self.assertRaisesRegex(ValueError, "SYNAPSE_NONCE_REPLAY_BLOCKED"):
            verify_hotkey_synapse_envelope(42, env, sec_map, seen_nonces)

        # Cross-subnet replay on netuid=18 blocked
        with self.assertRaisesRegex(ValueError, "CROSS_SUBNET_NETUID_REPLAY_BLOCKED"):
            verify_hotkey_synapse_envelope(18, env, sec_map, set())

        # Forged signature blocked
        forged = dict(env)
        forged["nonce"] = 102
        forged["signature_hex"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "HOTKEY_SPOOFED_OR_UNKNOWN_SIGNATURE"):
            verify_hotkey_synapse_envelope(42, forged, sec_map, seen_nonces)

    def test_12_crv3_pre_reveal_envelope_blocks_unmasked_weights_and_salt(self) -> None:
        h = "d" * 64
        verify_crv3_pre_reveal_commit_envelope({"netuid": 42, "weight_commit_hash": h})
        for leak_field in ("weights_u16", "raw_weights", "reveal_salt", "plaintext_weights"):
            with self.assertRaisesRegex(ValueError, "CRV3_PRE_REVEAL_PLAINTEXT_WEIGHT_LEAK"):
                verify_crv3_pre_reveal_commit_envelope(
                    {"weight_commit_hash": h, leak_field: [1, 2]}
                )

    def test_13_crv3_commit_reveal_enforces_delay_expiry_and_exact_binding(self) -> None:
        salt = "e" * 64
        uids = [0, 1, 2]
        wts = [30_000, 20_000, 15_535]
        chash = compute_crv3_weight_commitment(42, 5, "val_0", uids, wts, salt, 16)

        # Same-tempo reveal blocked
        with self.assertRaisesRegex(ValueError, "CRV3_SAME_TEMPO_PREMATURE_REVEAL_BLOCKED"):
            verify_crv3_weight_reveal(42, 5, 5, "val_0", chash, uids, wts, salt, 16)

        # Next-tempo reveal succeeds
        verify_crv3_weight_reveal(42, 5, 6, "val_0", chash, uids, wts, salt, 16)

        # Expired (> +2 tempos) reveal blocked
        with self.assertRaisesRegex(ValueError, "CRV3_EXPIRED_STALE_TEMPO_REVEAL_BLOCKED"):
            verify_crv3_weight_reveal(42, 5, 8, "val_0", chash, uids, wts, salt, 16)

        # Tampered weight vector blocked
        with self.assertRaisesRegex(ValueError, "CRV3_COMMIT_REVEAL_HASH_MISMATCH"):
            verify_crv3_weight_reveal(42, 5, 6, "val_0", chash, uids, [29_999, 20_000, 15_535], salt, 16)

    def test_14_u16_weight_vector_validation_bounds(self) -> None:
        validate_u16_weight_vector([0, 1], [65_535, 0], 16)
        with self.assertRaisesRegex(ValueError, "U16_WEIGHT_VALUE_OUT_OF_BOUNDS"):
            validate_u16_weight_vector([0], [65_536], 16)
        with self.assertRaisesRegex(ValueError, "U16_WEIGHT_ALL_ZERO_VECTOR_REJECTED"):
            validate_u16_weight_vector([0, 1], [0, 0], 16)
        with self.assertRaisesRegex(ValueError, "U16_WEIGHT_DUPLICATE_MINER_UID"):
            validate_u16_weight_vector([1, 1], [100, 200], 16)

    def test_15_validator_minimum_stake_permit_and_immunity_period_guards(self) -> None:
        verify_validator_stake_permit(MIN_VALIDATOR_PERMIT_STAKE_RAO)
        with self.assertRaisesRegex(ValueError, "SUB_MINIMUM_VALIDATOR_STAKE_REJECTED"):
            verify_validator_stake_permit(MIN_VALIDATOR_PERMIT_STAKE_RAO - 1)

        with self.assertRaisesRegex(ValueError, "IMMUNITY_PERIOD_DEREGISTRATION_BLOCKED"):
            verify_uid_deregistration_immunity(500, 500 + DEFAULT_IMMUNITY_PERIOD_BLOCKS - 1)
        verify_uid_deregistration_immunity(500, 500 + DEFAULT_IMMUNITY_PERIOD_BLOCKS)

    def test_16_subtensor_rao_conservation_halts_on_one_rao_drift(self) -> None:
        self.assertEqual(
            verify_tempo_rao_emission_conservation(
                180_000_000, [205_000_000, 205_000_000], [410_000_000], RAO_PER_TAO
            ),
            0,
        )
        with self.assertRaisesRegex(ValueError, "RAO_EMISSION_CONSERVATION_DRIFT"):
            verify_tempo_rao_emission_conservation(
                180_000_000, [205_000_000, 205_000_000], [410_000_001], RAO_PER_TAO
            )

    # ==================== 17..24: YUMA CONSENSUS KAPPA-CLIPPING & LIQUID ALPHA ====================

    def test_17_kappa_clip_threshold_zeros_minority_cartel_self_dealing(self) -> None:
        # 72% honest stake assigns 0; 28% cartel stake assigns 65535 -> W_bar == 0
        col = [0, 0, 0, 0, 0, 0, U16_MAX, U16_MAX]
        w_bar = compute_stake_weighted_kappa_clip_threshold(VALIDATOR_STAKES_RAO_8, col, KAPPA_U16)
        self.assertEqual(w_bar, 0)

    def test_18_yuma_consensus_strips_100pct_of_28pct_cartel_miner_and_validator_rewards(self) -> None:
        # V0..V5 (72% stake) weight honest miners M0..M3; V6..V7 (28% stake) self-deal 100% to M14, M15
        w_mat = [
            [20_000 if m < 4 else 0 for m in range(16)] for _ in range(6)
        ] + [
            [U16_MAX if m in (14, 15) else 0 for m in range(16)] for _ in range(2)
        ]
        yuma = run_yuma_consensus_tempo(VALIDATOR_STAKES_RAO_8, w_mat, None, RAO_PER_TAO)
        self.assertEqual(yuma["miner_incentives_rao"][14], 0)
        self.assertEqual(yuma["miner_incentives_rao"][15], 0)
        self.assertEqual(yuma["validator_trust_e9"][6], 0)
        self.assertEqual(yuma["validator_trust_e9"][7], 0)
        self.assertEqual(yuma["validator_dividends_rao"][6], 0)
        self.assertEqual(yuma["validator_dividends_rao"][7], 0)

        # Contrast with naive unclipped baseline where cartel steals ~28% of miner pool!
        naive = run_naive_unclipped_baseline_tempo(VALIDATOR_STAKES_RAO_8, w_mat, RAO_PER_TAO)
        self.assertGreater(
            naive["miner_incentives_rao"][14] + naive["miner_incentives_rao"][15],
            100_000_000,
        )

    def test_19_yuma_exact_zero_rao_apportionment_across_prime_emission_amounts(self) -> None:
        w_mat = [[10_000 + (v * 7 + m * 13) for m in range(7)] for v in range(8)]
        for odd_emission in (1_000_000_007, 999_999_937, 314_159_265):
            res = run_yuma_consensus_tempo(VALIDATOR_STAKES_RAO_8, w_mat, None, odd_emission)
            tot = (
                res["owner_cut_rao"]
                + sum(res["validator_dividends_rao"])
                + sum(res["miner_incentives_rao"])
            )
            self.assertEqual(tot, odd_emission)

    def test_20_liquid_alpha_ema_bond_convergence_over_multi_tempos(self) -> None:
        w_mat = [[30_000 if m < 4 else 1_000 for m in range(8)] for _ in range(8)]
        bonds = None
        for _ in range(6):
            res = run_yuma_consensus_tempo(
                VALIDATOR_STAKES_RAO_8, w_mat, bonds, RAO_PER_TAO, liquid_alpha_enabled=True
            )
            bonds = res["bonds_e9"]
        self.assertIsNotNone(bonds)
        # Highest-stake validator V0 holds strictly larger bond share on M0 than V5
        if bonds is not None:
            self.assertGreater(bonds[0][0], bonds[5][0])

    # ==================== 21..30: 160-EPOCH BENCHMARK, 80-TEMPO LIFECYCLE, 15/15 SECURITY & CSP ====================

    def test_21_160_epoch_benchmark_zero_parasitic_drain_and_honest_disclosure(self) -> None:
        bm = self.REPORT_CACHE["poi_and_yuma_collusion_benchmark_160"]
        self.assertEqual(bm["benchmark_classification"], "LOCAL_SIMULATION_BENCHMARK")
        self.assertIs(bm["live_mainnet_tao_claimed"], False)
        self.assertEqual(bm["epochs_total"], 160)
        self.assertEqual(bm["regimes_count"], 8)
        self.assertEqual(bm["spoof_and_copycat_attempts_blocked"], 320)
        self.assertEqual(bm["spoof_and_copycat_attempts_total"], 320)

        vs = bm["systems_comparison"]["verisubnet_v1_poi_crv3_yuma_clipped"]
        nv = bm["systems_comparison"]["naive_unclipped_stake_weighted_baseline"]
        op = bm["systems_comparison"]["open_weights_no_poi_public_synapse_baseline"]
        self.assertEqual(vs["parasitic_cabal_and_copycat_tao_drained"], 0.0)
        self.assertEqual(vs["honest_miner_incentive_share_pct"], 100.0)
        self.assertEqual(vs["cabal_validator_mean_trust_pct"], 0.0)
        self.assertGreater(vs["honest_validator_mean_trust_pct"], 99.0)
        self.assertGreater(nv["parasitic_cabal_and_copycat_tao_drained"], 15.0)
        self.assertGreater(
            op["parasitic_cabal_and_copycat_tao_drained"],
            nv["parasitic_cabal_and_copycat_tao_drained"],
        )

    def test_22_80_tempo_subtensor_lifecycle_28800_blocks_80_tao_zero_rao_drift(self) -> None:
        sub = self.REPORT_CACHE["subtensor_tempo_lifecycle_80"]
        self.assertEqual(sub["netuid"], VERISUBNET_DEFAULT_NETUID)
        self.assertEqual(sub["tempos_simulated_total"], 80)
        self.assertEqual(sub["blocks_simulated_total"], 28_800)
        self.assertEqual(sub["total_emitted_rao"], 80 * RAO_PER_TAO)
        self.assertEqual(sub["owner_cut_total_rao"], 14_400_000_000)
        self.assertEqual(sub["validator_dividends_total_rao"], 32_800_000_000)
        self.assertEqual(sub["miner_incentives_total_rao"], 32_800_000_000)
        self.assertEqual(sub["max_rao_conservation_drift"], 0)
        self.assertEqual(sub["crv3_weight_reveals_verified"], 79 * 8)
        self.assertGreaterEqual(sub["immunity_compliant_uid_replacements"], 15)

    def test_23_protocol_invariant_seal_constants_exact(self) -> None:
        ps = self.REPORT_CACHE["subtensor_protocol_invariant_seal"]
        self.assertEqual(ps["netuid"], 42)
        self.assertEqual(ps["tempo_blocks"], 360)
        self.assertEqual(ps["u16_max"], 65_535)
        self.assertEqual(ps["kappa_u16"], 32_768)
        self.assertEqual(ps["owner_cut_bps"] + ps["validator_dividends_bps"] + ps["miner_incentives_bps"], 10_000)

    def test_24_fifteen_bittensor_security_verifications_all_blocked(self) -> None:
        sec = self.REPORT_CACHE["fifteen_bittensor_subnet_security_verifications"]
        self.assertEqual(len(sec), 15)
        for idx, (aid, obj) in enumerate(sorted(sec.items())):
            self.assertTrue(obj["blocked"], aid)
            self.assertEqual(obj["merkle_leaf_index"], 241 + idx)

    def test_25_strict_csp_explorer_html_zero_inline_style_and_two_valid_svgs(self) -> None:
        aud = audit_explorer_html_csp(self.EXPLORER_CACHE)
        self.assertTrue(aud["strict_csp_verified"])
        self.assertEqual(aud["external_urls_count"], 0)
        self.assertEqual(aud["inline_svg_count"], 2)
        self.assertTrue(aud["zero_inner_html_and_download"])

    def test_26_explorer_csp_auditor_rejects_script_external_url_download_and_inline_style(self) -> None:
        with self.assertRaises(ValueError):
            audit_explorer_html_csp(self.EXPLORER_CACHE + "<script>1</script>")
        with self.assertRaises(ValueError):
            audit_explorer_html_csp(self.EXPLORER_CACHE + '<a download="x.csv">x</a>')
        with self.assertRaises(ValueError):
            audit_explorer_html_csp(self.EXPLORER_CACHE.replace("<h1>", '<h1 style="margin:0">'))
        with self.assertRaises(ValueError):
            audit_explorer_html_csp(
                self.EXPLORER_CACHE.replace("LOCAL_SIMULATION_BENCHMARK", "https://bittensor.com")
            )

    # ==================== 27..42: CLI FAIL-CLOSED RC=2, 7/7 PATH GUARD, 135+ TAMPER MATRIX ====================

    def test_27_cli_self_test_and_verify_report_succeed_cleanly(self) -> None:
        r1 = _run_cli_subproc(["--self-test"])
        self.assertEqual(r1.returncode, 0, r1.stderr)
        p1 = json.loads(r1.stdout.strip())
        self.assertTrue(p1["ok"])
        self.assertGreaterEqual(p1["fields_verified_count"], 135)

        r2 = _run_cli_subproc(["--verify-report"])
        self.assertEqual(r2.returncode, 0, r2.stderr)
        p2 = json.loads(r2.stdout.strip())
        self.assertEqual(p1["report_canonical_sha256"], p2["report_canonical_sha256"])

    def test_28_cli_explicit_report_path_and_verify_out_dir_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt1_vout_") as td:
            out_d = pathlib.Path(td) / "verify_out"
            r = _run_cli_subproc(
                [
                    "--verify-report",
                    "--report-path",
                    str(STAGE_DIR / DEFAULT_REPORT_NAME),
                    "--out-dir",
                    str(out_d),
                ]
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue((out_d / "verisubnet_v1_verify_result.json").is_file())

    def test_29_cli_self_test_optional_out_dir_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt1_sout_") as td:
            out_d = pathlib.Path(td) / "self_out"
            r = _run_cli_subproc(["--self-test", "--out-dir", str(out_d)])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue((out_d / "verisubnet_v1_selftest.json").is_file())

    def test_30_cli_two_pass_144_char_sticky_tmpdir_out1_equals_out2_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt1_t30_") as base_tmp:
            pad_len = max(16, 144 - len(base_tmp) - 1)
            long_tmp = pathlib.Path(base_tmp) / ("t" * pad_len)
            os.mkdir(str(long_tmp), 0o777)
            try:
                os.chmod(str(long_tmp), 0o1777)
            except OSError:
                os.chmod(str(long_tmp), 0o777)
            self.assertGreaterEqual(len(str(long_tmp)), 144)

            env_long = {"TMPDIR": str(long_tmp), "TMP": str(long_tmp), "TEMP": str(long_tmp)}
            o1 = _run_cli_subproc(["--self-test"], extra_env=env_long)
            o2 = _run_cli_subproc(["--self-test"], extra_env=env_long)
            self.assertEqual(o1.returncode, 0, o1.stderr)
            self.assertEqual(o2.returncode, 0, o2.stderr)
            self.assertEqual(o1.stdout, o2.stdout)

    def test_31_cli_render_explorer_to_external_tempdir_and_reverify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt1_render_") as td:
            out_sub = pathlib.Path(td) / "rendered_out"
            res = _run_cli_subproc(["--render-explorer", "--out-dir", str(out_sub)])
            self.assertEqual(res.returncode, 0, res.stderr)
            rep_file = out_sub / DEFAULT_REPORT_NAME
            htm_file = out_sub / DEFAULT_EXPLORER_NAME
            self.assertTrue(rep_file.is_file())
            self.assertTrue(htm_file.is_file())
            vres = _run_cli_subproc(["--verify-report", str(rep_file)])
            self.assertEqual(vres.returncode, 0, vres.stderr)

    def test_32_cli_unknown_flags_empty_args_and_ambiguous_paths_exit_rc2(self) -> None:
        for bad_args in (
            [],
            ["--unknown-flag"],
            ["--self-test", "--verify-report"],
            ["--render-explorer"],
            ["--verify-report", "a.json", "--report-path", "b.json"],
        ):
            r = _run_cli_subproc(bad_args)
            self.assertEqual(r.returncode, 2, f"Expected rc=2 for {bad_args}")

    def test_33_cli_inc01_seven_forbidden_path_tokens_fail_closed_pre_mkdir(self) -> None:
        self.assertEqual(len(FORBIDDEN_PATH_TOKENS), 7)
        with tempfile.TemporaryDirectory(prefix="bt1_inc01_") as td:
            for tok in FORBIDDEN_PATH_TOKENS:
                cand = pathlib.Path(td) / f"dir_{tok}_probe"
                r = _run_cli_subproc(["--render-explorer", "--out-dir", str(cand)])
                self.assertEqual(r.returncode, 2, f"Token {tok} must exit rc=2")
                self.assertFalse(cand.exists(), f"Directory must NOT be created for {tok}")

    def test_34_cli_rejects_stage_overlap_parent_traversal_and_bad_tmpdir_rc2(self) -> None:
        self.assertEqual(
            _run_cli_subproc(["--render-explorer", "--out-dir", str(STAGE_DIR / "sub")]).returncode,
            2,
        )
        self.assertEqual(
            _run_cli_subproc(["--render-explorer", "--out-dir", "safe/../bad_out"]).returncode,
            2,
        )
        self.assertEqual(
            _run_cli_subproc(["--self-test"], extra_env={"TMPDIR": str(STAGE_DIR)}).returncode,
            2,
        )
        self.assertEqual(
            _run_cli_subproc(
                ["--self-test"],
                extra_env={"TMPDIR": str(STAGE_DIR.parent / "nonexistent_bt1_tmp")},
            ).returncode,
            2,
        )

    def test_35_cli_rejects_missing_malformed_and_non_object_json_report_rc2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt1_badjson_") as td:
            missing = pathlib.Path(td) / "missing.json"
            self.assertEqual(_run_cli_subproc(["--verify-report", str(missing)]).returncode, 2)

            bad1 = pathlib.Path(td) / "corrupt.json"
            bad1.write_text("{not_valid_json", encoding="ascii")
            self.assertEqual(_run_cli_subproc(["--verify-report", str(bad1)]).returncode, 2)

            bad2 = pathlib.Path(td) / "list_root.json"
            bad2.write_text("[1, 2, 3]\n", encoding="ascii")
            self.assertEqual(_run_cli_subproc(["--verify-report", str(bad2)]).returncode, 2)

    def test_36_cli_rejects_non_ascii_report_file_rc2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt1_nonascii_") as td:
            bad = pathlib.Path(td) / "utf8.json"
            bad.write_bytes(b'{"bad":"\xc3\xa9"}\n')
            self.assertEqual(_run_cli_subproc(["--verify-report", str(bad)]).returncode, 2)

    def test_37_cli_rejects_symlink_output_and_input_rc2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt1_sym_") as td:
            real_dir = pathlib.Path(td) / "real_target"
            real_dir.mkdir()
            sym_dir = pathlib.Path(td) / "sym_out"
            try:
                os.symlink(str(real_dir), str(sym_dir), target_is_directory=True)
            except (OSError, NotImplementedError):
                return
            self.assertEqual(
                _run_cli_subproc(["--render-explorer", "--out-dir", str(sym_dir)]).returncode,
                2,
            )

    def test_38_cli_preprobes_readonly_0555_dir_and_0444_target_file_rc2(self) -> None:
        if os.name == "nt":
            return
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return
        with tempfile.TemporaryDirectory(prefix="bt1_ro_") as td:
            ro_parent = pathlib.Path(td) / "ro_parent"
            ro_parent.mkdir(mode=0o555)
            os.chmod(str(ro_parent), 0o555)
            try:
                r1 = _run_cli_subproc(
                    ["--render-explorer", "--out-dir", str(ro_parent / "child_out")]
                )
                self.assertEqual(r1.returncode, 2)
                self.assertFalse((ro_parent / "child_out").exists())
            finally:
                os.chmod(str(ro_parent), 0o755)

            rw_dir = pathlib.Path(td) / "rw_dir"
            rw_dir.mkdir(mode=0o755)
            locked_html = rw_dir / DEFAULT_EXPLORER_NAME
            locked_html.write_text("locked\n", encoding="ascii")
            os.chmod(str(locked_html), 0o444)
            try:
                r2 = _run_cli_subproc(["--render-explorer", "--out-dir", str(rw_dir)])
                self.assertEqual(r2.returncode, 2)
            finally:
                os.chmod(str(locked_html), 0o644)

    def test_39_cli_rejects_input_parent_traversal_rc2(self) -> None:
        r = _run_cli_subproc(["--verify-report", "sub/../verisubnet_v1_verification_report.json"])
        self.assertEqual(r.returncode, 2)

    def test_40_deep_135_plus_field_tamper_matrix_all_rejected_rc2(self) -> None:
        base = self.REPORT_CACHE
        mutators: List[Tuple[str, Callable[[Dict[str, Any]], None]]] = [
            ("cls", lambda d: d.__setitem__("benchmark_classification", "MAINNET_CLAIM")),
            ("tao", lambda d: d.__setitem__("live_mainnet_tao_claimed", True)),
            ("tz", lambda d: d.__setitem__("timezone_standard", "BAD_TZ_STD")),
            ("ver", lambda d: d.__setitem__("version", "9.9.9")),
            ("seed", lambda d: d.__setitem__("benchmark_seed", "TAMPERED_SEED")),
            ("proj", lambda d: d.__setitem__("project_name", "Tampered")),
            ("hack", lambda d: d.__setitem__("hackathon", "Tampered")),
            ("stat", lambda d: d.__setitem__("release_status", "TAMPERED")),
            ("tracks", lambda d: d["target_tracks"].append("Extra")),
            ("extra_top", lambda d: d.__setitem__("unexpected_extra_key", 1)),
            ("del_top", lambda d: d.pop("target_tracks", None)),
            (
                "mk_size",
                lambda d: d["rfc6962_provenance_merkle_log_256"].__setitem__("tree_size", 255),
            ),
            (
                "mk_root",
                lambda d: d["rfc6962_provenance_merkle_log_256"].__setitem__(
                    "final_merkle_root", "0" * 64
                ),
            ),
            (
                "mk_cp64",
                lambda d: d["rfc6962_provenance_merkle_log_256"]["checkpoint_roots"].__setitem__(
                    "size_64", "1" * 64
                ),
            ),
            (
                "mk_cp160",
                lambda d: d["rfc6962_provenance_merkle_log_256"]["checkpoint_roots"].__setitem__(
                    "size_160", "2" * 64
                ),
            ),
            (
                "mk_cp240",
                lambda d: d["rfc6962_provenance_merkle_log_256"]["checkpoint_roots"].__setitem__(
                    "size_240", "3" * 64
                ),
            ),
            (
                "sub_netuid",
                lambda d: d["subtensor_tempo_lifecycle_80"].__setitem__("netuid", 99),
            ),
            (
                "sub_blocks",
                lambda d: d["subtensor_tempo_lifecycle_80"].__setitem__(
                    "blocks_simulated_total", 28799
                ),
            ),
            (
                "sub_drift",
                lambda d: d["subtensor_tempo_lifecycle_80"].__setitem__(
                    "max_rao_conservation_drift", 1
                ),
            ),
            (
                "sub_own",
                lambda d: d["subtensor_tempo_lifecycle_80"].__setitem__("owner_cut_total_rao", 1),
            ),
            (
                "sub_val",
                lambda d: d["subtensor_tempo_lifecycle_80"].__setitem__(
                    "validator_dividends_total_rao", 1
                ),
            ),
            (
                "sub_min",
                lambda d: d["subtensor_tempo_lifecycle_80"].__setitem__(
                    "miner_incentives_total_rao", 1
                ),
            ),
            (
                "sub_crv3",
                lambda d: d["subtensor_tempo_lifecycle_80"].__setitem__(
                    "crv3_weight_reveals_verified", 0
                ),
            ),
            (
                "sub_repl",
                lambda d: d["subtensor_tempo_lifecycle_80"].__setitem__(
                    "immunity_compliant_uid_replacements", 0
                ),
            ),
            (
                "proto_kappa",
                lambda d: d["subtensor_protocol_invariant_seal"].__setitem__("kappa_u16", 100),
            ),
            (
                "proto_u16",
                lambda d: d["subtensor_protocol_invariant_seal"].__setitem__("u16_max", 65534),
            ),
            (
                "proto_rao",
                lambda d: d["subtensor_protocol_invariant_seal"].__setitem__("rao_per_tao", 100),
            ),
            (
                "proto_steps",
                lambda d: d["subtensor_protocol_invariant_seal"].__setitem__("poi_trace_steps", 3),
            ),
            (
                "bm_drain",
                lambda d: d["poi_and_yuma_collusion_benchmark_160"]["systems_comparison"][
                    "verisubnet_v1_poi_crv3_yuma_clipped"
                ].__setitem__("parasitic_cabal_and_copycat_tao_drained", 0.001),
            ),
            (
                "bm_share",
                lambda d: d["poi_and_yuma_collusion_benchmark_160"]["systems_comparison"][
                    "verisubnet_v1_poi_crv3_yuma_clipped"
                ].__setitem__("honest_miner_incentive_share_pct", 99.0),
            ),
            (
                "bm_spoof",
                lambda d: d["poi_and_yuma_collusion_benchmark_160"].__setitem__(
                    "spoof_and_copycat_attempts_blocked", 319
                ),
            ),
            (
                "csp_sha",
                lambda d: d["strict_csp_explorer_audit"].__setitem__("html_sha256", "a" * 64),
            ),
            (
                "csp_bytes",
                lambda d: d["strict_csp_explorer_audit"].__setitem__("html_bytes", 99),
            ),
        ]

        # Add per-regime (8 x 6 = 48), per-attack (15 x 3 = 45), inclusion (6), consistency (3) => 135+ mutations!
        for rkey in sorted(base["poi_and_yuma_collusion_benchmark_160"]["regime_breakdown"].keys()):
            for fld, bad_v in (
                ("epochs", 19),
                ("task_family", "TAMPERED_TASK"),
                ("verisubnet_parasitic_tao_drained", 0.5),
                ("naive_unclipped_parasitic_tao_drained", 0.0),
                ("open_no_poi_parasitic_tao_drained", 0.0),
                ("spoof_and_copycat_attempts_blocked", 0),
            ):
                mutators.append(
                    (
                        f"rg_{rkey}_{fld}",
                        lambda d, rk=rkey, f=fld, bv=bad_v: d["poi_and_yuma_collusion_benchmark_160"][
                            "regime_breakdown"
                        ][rk].__setitem__(f, bv),
                    )
                )

        for akey in sorted(base["fifteen_bittensor_subnet_security_verifications"].keys()):
            mutators.append(
                (
                    f"atk_blk_{akey}",
                    lambda d, ak=akey: d["fifteen_bittensor_subnet_security_verifications"][
                        ak
                    ].__setitem__("blocked", False),
                )
            )
            mutators.append(
                (
                    f"atk_code_{akey}",
                    lambda d, ak=akey: d["fifteen_bittensor_subnet_security_verifications"][
                        ak
                    ].__setitem__("rejection_code", "TAMPERED_CODE"),
                )
            )
            mutators.append(
                (
                    f"atk_idx_{akey}",
                    lambda d, ak=akey: d["fifteen_bittensor_subnet_security_verifications"][
                        ak
                    ].__setitem__("merkle_leaf_index", 0),
                )
            )

        for i in range(6):
            mutators.append(
                (
                    f"inc_proof_{i}",
                    lambda d, idx=i: d["rfc6962_provenance_merkle_log_256"]["inclusion_proofs"][
                        idx
                    ].__setitem__("leaf_hash", "e" * 64),
                )
            )
        for i in range(3):
            mutators.append(
                (
                    f"cons_proof_{i}",
                    lambda d, idx=i: d["rfc6962_provenance_merkle_log_256"]["consistency_proofs"][
                        idx
                    ].__setitem__("root_b", "d" * 64),
                )
            )

        self.assertGreaterEqual(len(mutators), 135)
        for label, fn in mutators:
            tampered = copy.deepcopy(base)
            fn(tampered)
            with self.assertRaises(ValueError, msg=f"Mutation {label} was not rejected!"):
                verify_verisubnet_v1_report_dict(tampered, STAGE_DIR)

        with tempfile.TemporaryDirectory(prefix="bt1_tamper_cli_") as td:
            tfile = pathlib.Path(td) / "tampered_report.json"
            sample_bad = copy.deepcopy(base)
            sample_bad["subtensor_tempo_lifecycle_80"]["max_rao_conservation_drift"] = 1
            tfile.write_text(json.dumps(sample_bad), encoding="ascii")
            self.assertEqual(_run_cli_subproc(["--verify-report", str(tfile)]).returncode, 2)

    def test_41_report_canonical_json_is_sorted_and_indented(self) -> None:
        raw = (STAGE_DIR / DEFAULT_REPORT_NAME).read_bytes().decode("ascii")
        parsed = json.loads(raw)
        reserialized = json.dumps(parsed, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        self.assertEqual(raw, reserialized)

    def test_42_license_file_is_mit_and_non_empty(self) -> None:
        lic = (STAGE_DIR / "LICENSE").read_bytes().decode("ascii")
        self.assertIn("MIT License", lic)
        self.assertIn("Permission is hereby granted", lic)

    # ==================== 43..50: STAGE HYGIENE, AST, OPSEC & README 11/11 MANIFEST ====================

    def test_43_exact_12_flat_stage_files_zero_subdirs_zero_symlinks_zero_pyc(self) -> None:
        entries = sorted(p.name for p in STAGE_DIR.iterdir())
        self.assertEqual(tuple(entries), EXPECTED_12_STAGE_FILES)
        for p in STAGE_DIR.iterdir():
            self.assertFalse(p.is_symlink(), f"Symlink forbidden: {p.name}")
            self.assertTrue(p.is_file(), f"Subdirectory forbidden: {p.name}")
            self.assertFalse(p.name.endswith(".pyc"), f".pyc forbidden: {p.name}")

    def test_44_all_12_stage_files_pure_ascii_and_pure_lf(self) -> None:
        mp4_raw = (STAGE_DIR / "verisubnet_v1_demo_60s.mp4").read_bytes()
        self.assertGreater(len(mp4_raw), 100_000)
        self.assertEqual(mp4_raw[4:8], b"ftyp")
        for fname in EXPECTED_TEXT_FILES:
            raw = (STAGE_DIR / fname).read_bytes()
            self.assertGreater(len(raw), 0, fname)
            self.assertNotIn(b"\r", raw, f"CR byte forbidden in {fname}")
            try:
                raw.decode("ascii")
            except UnicodeDecodeError as exc:
                self.fail(f"Non-ASCII byte in {fname}: {exc}")

    def test_45_python_ast_zero_assert_zero_bare_except_zero_finally_jumps(self) -> None:
        py_files = [f for f in EXPECTED_12_STAGE_FILES if f.endswith(".py")]
        self.assertEqual(len(py_files), 8)
        for fname in py_files:
            src = (STAGE_DIR / fname).read_bytes().decode("ascii")
            tree = ast.parse(src, filename=fname)
            for node in ast.walk(tree):
                self.assertNotIsInstance(node, ast.Assert, f"assert forbidden in {fname}")
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, f"bare except forbidden in {fname}")
                if isinstance(node, ast.Try) and node.finalbody:
                    for fnode in node.finalbody:
                        for sub in ast.walk(fnode):
                            self.assertNotIsInstance(
                                sub,
                                (ast.Return, ast.Break, ast.Continue),
                                f"control-flow jump in finally forbidden in {fname}",
                            )

    def test_46_python_modules_enforce_sys_dont_write_bytecode(self) -> None:
        for fname in EXPECTED_12_STAGE_FILES:
            if fname.endswith(".py"):
                txt = (STAGE_DIR / fname).read_bytes().decode("ascii")
                self.assertIn("sys.dont_write_bytecode = True", txt, fname)

    def test_47_on_disk_report_and_explorer_match_fresh_recompute_bit_for_bit(self) -> None:
        disk_rep_bytes = (STAGE_DIR / DEFAULT_REPORT_NAME).read_bytes()
        exp_rep_bytes = (
            json.dumps(self.REPORT_CACHE, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        ).encode("ascii")
        self.assertEqual(disk_rep_bytes, exp_rep_bytes)
        self.assertEqual(
            (STAGE_DIR / DEFAULT_EXPLORER_NAME).read_bytes(),
            self.EXPLORER_CACHE.encode("ascii"),
        )

    def test_48_hygiene_zero_local_paths_zero_ipv4_literals_zero_banned_timezones(self) -> None:
        win_drive = r"\b[A-Za-z]:" + "\\\\"
        unix_host = "/" + "(?:opt|ro" + "ot|home|Users|srv)/"
        ipv4_pat = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
        cred_pat = r"(?:@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\bghp_[A-Za-z0-9]{20,}|\bsk-[A-Za-z0-9]{20,})"
        host_re = re.compile(f"(?:{win_drive}|{unix_host}|{ipv4_pat}|{cred_pat})")

        tz_tokens = ("U" + "TC", "I" + "CT", "P" + "ST", "E" + "ST", "G" + "MT")
        tz_re = re.compile(r"\b(?:" + "|".join(tz_tokens) + r")\b")

        for fname in EXPECTED_TEXT_FILES:
            txt = (STAGE_DIR / fname).read_bytes().decode("ascii")
            self.assertIsNone(tz_re.search(txt), f"Non-VN timezone token leaked in {fname}")
            if fname not in ("test_verisubnet_v1.py", "verify_verisubnet_v1_github_ready.mjs"):
                self.assertIsNone(host_re.search(txt), f"Host path, IPv4, or credential leaked in {fname}")

    def test_49_readme_pins_exact_11_sibling_byte_sizes_and_sha256_digests(self) -> None:
        readme_txt = (STAGE_DIR / "README.md").read_bytes().decode("ascii")
        self.assertIn("LOCAL_SIMULATION_BENCHMARK", readme_txt)
        self.assertIn("OPEN_SOURCE_RELEASE_V1", readme_txt)
        self.assertIn("gio VN", readme_txt)
        self.assertIn("live_mainnet_tao_claimed = false", readme_txt)

        siblings = [f for f in EXPECTED_12_STAGE_FILES if f not in ("README.md", "SHA256SUMS.txt")]
        self.assertEqual(len(siblings), 20)
        for sib in siblings:
            raw = (STAGE_DIR / sib).read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            expected_row = f"| `{sib}` | `{len(raw)}` | `{sha}` |"
            self.assertIn(expected_row, readme_txt, f"Missing/drifted README manifest row for {sib}")

        sums_lines = (STAGE_DIR / "SHA256SUMS.txt").read_bytes().decode("ascii").strip().splitlines()
        non_sums = [f for f in EXPECTED_12_STAGE_FILES if f != "SHA256SUMS.txt"]
        self.assertEqual(len(sums_lines), 21)
        for idx, sib in enumerate(non_sums):
            sha = hashlib.sha256((STAGE_DIR / sib).read_bytes()).hexdigest()
            self.assertEqual(sums_lines[idx], f"{sha}  {sib}")

    def test_50_readme_decimal_inequalities_hold_mathematically(self) -> None:
        readme_txt = (STAGE_DIR / "README.md").read_bytes().decode("ascii")
        pattern = re.compile(
            r"(?<![A-Za-z0-9_.\-/])(-?\d+(?:\.\d+)?)\s*(<=|>=|<|>|==)\s*(-?\d+(?:\.\d+)?)(?![A-Za-z0-9_.\-/])"
        )
        matches = pattern.findall(readme_txt)
        self.assertGreaterEqual(len(matches), 8)
        for lhs_s, op_s, rhs_s in matches:
            lhs = decimal.Decimal(lhs_s)
            rhs = decimal.Decimal(rhs_s)
            if op_s == "<":
                ok = lhs < rhs
            elif op_s == "<=":
                ok = lhs <= rhs
            elif op_s == ">":
                ok = lhs > rhs
            elif op_s == ">=":
                ok = lhs >= rhs
            else:
                ok = lhs == rhs
            self.assertTrue(ok, f"False README inequality: {lhs_s} {op_s} {rhs_s}")


if __name__ == "__main__":
    unittest.main(verbosity=2)

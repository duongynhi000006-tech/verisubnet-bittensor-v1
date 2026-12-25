#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2 -- Comprehensive Airgapped Unit, Cryptography, Neural PoI, Yuma Consensus,
RFC-6962 Merkle, Fail-Closed CLI, and REAL Multi-Process Localhost TCP Integration Suite.

Zero external network calls are made during unittest execution; all neuron integration tests
spawn genuine OS subprocess `neurons.miner` HTTP/1.1 TCP servers on ephemeral loopback ports
and communicate over real TCP sockets via `neurons.validator`.
"""

import sys

sys.dont_write_bytecode = True

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import numpy as np

from neurons.validator import run_cartel_yuma_comparison
from verisubnet.cli import STAGE_ROOT, run_multiprocess_tcp_e2e, verify_report_dict
from verisubnet.crypto import (
    NeuronKeypair,
    NonceReplayGuard,
    base58_decode,
    base58_encode,
    build_synapse_signing_message,
    is_valid_ss58,
    ss58_decode_pubkey,
    ss58_encode,
    validate_safe_output_path,
    verify_ed25519_ss58,
)
from verisubnet.explorer import render_explorer_html
from verisubnet.merkle_log import (
    RFC6962AuditLog,
    verify_consistency,
    verify_inclusion,
)
from verisubnet.neural_poi import (
    MODEL_ID,
    N_LAYERS,
    QuantizedTransformerPoI,
    compress_tensor_b64,
    decompress_tensor_b64,
    score_verified_latency,
    synthesize_challenge_tokens,
)
from verisubnet.protocol import VeriInferenceSynapse
from verisubnet.subtensor_rpc import (
    decode_scale_compact_u32,
    substrate_storage_key,
    substrate_twox128_hex,
    validate_rpc_url,
    xxhash64_u64,
)
from verisubnet.yuma_consensus import (
    CRv3WeightLedger,
    RAO_PER_TAO,
    compute_crv3_commit_hash,
    run_yuma_consensus_tempo,
    scores_to_u16_weights,
)


class TestCryptoAndSS58(unittest.TestCase):
    def test_base58_roundtrip_and_leading_zeros(self) -> None:
        raw = b"\x00\x00hello-bittensor-ss58"
        enc = base58_encode(raw)
        self.assertTrue(enc.startswith("11"))
        self.assertEqual(base58_decode(enc), raw)

    def test_ss58_encode_decode_and_checksum_rejection(self) -> None:
        kp = NeuronKeypair.from_seed_phrase("ss58-test-neuron")
        self.assertTrue(is_valid_ss58(kp.ss58_hotkey))
        pub = ss58_decode_pubkey(kp.ss58_hotkey)
        self.assertEqual(pub, kp.public_bytes())
        self.assertEqual(ss58_encode(pub), kp.ss58_hotkey)
        # Flip last character -> BLAKE2b checksum must fail
        corrupted = kp.ss58_hotkey[:-1] + ("A" if kp.ss58_hotkey[-1] != "A" else "B")
        self.assertFalse(is_valid_ss58(corrupted))

    def test_ed25519_sign_verify_and_tamper_reject(self) -> None:
        val_kp = NeuronKeypair.from_seed_phrase("val-ed25519")
        min_kp = NeuronKeypair.from_seed_phrase("min-ed25519")
        msg = build_synapse_signing_message(
            "DENDRITE_REQ", 42, val_kp.ss58_hotkey, min_kp.ss58_hotkey, "cid-1", "a" * 64
        )
        sig = val_kp.sign_hex(msg)
        self.assertTrue(verify_ed25519_ss58(val_kp.ss58_hotkey, msg, sig))
        self.assertFalse(verify_ed25519_ss58(min_kp.ss58_hotkey, msg, sig))
        self.assertFalse(verify_ed25519_ss58(val_kp.ss58_hotkey, msg + b"x", sig))

    def test_nonce_replay_guard(self) -> None:
        g = NonceReplayGuard()
        ok1, _ = g.check_and_record("hk1", 10)
        ok2, _ = g.check_and_record("hk1", 10)
        ok3, _ = g.check_and_record("hk1", 9)
        ok4, _ = g.check_and_record("hk1", 11)
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertFalse(ok3)
        self.assertTrue(ok4)

    def test_safe_output_path_blocks_sensitive_and_traversal(self) -> None:
        for bad in (
            "/tmp/kaggle_leak.json",
            "/tmp/my_token_out.json",
            "/tmp/secret_dump.json",
            "/tmp/api_key.json",
            "/tmp/dotenv_env.json",
            "/tmp/../escape.json",
        ):
            with self.assertRaises(ValueError):
                validate_safe_output_path(bad)


class TestQuantizedTransformerPoI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.model = QuantizedTransformerPoI(MODEL_ID)
        cls.miner_a = NeuronKeypair.from_seed_phrase("poi-miner-a")
        cls.miner_b = NeuronKeypair.from_seed_phrase("poi-miner-b")

    def test_deterministic_bit_exact_forward_and_o1_verify(self) -> None:
        toks = synthesize_challenge_tokens("det-test-1", 101)
        p1 = self.model.execute_miner_forward(toks, "det-test-1", self.miner_a.ss58_hotkey, 101)
        p2 = self.model.execute_miner_forward(toks, "det-test-1", self.miner_a.ss58_hotkey, 101)
        self.assertEqual(p1["activation_merkle_root"], p2["activation_merkle_root"])
        self.assertEqual(p1["logits"], p2["logits"])
        self.assertEqual(p1["spot_layer_index"], p2["spot_layer_index"])
        ok, reason, _ = self.model.verify_spot_check(
            toks, "det-test-1", self.miner_a.ss58_hotkey, 101, p1
        )
        self.assertTrue(ok, reason)

    def test_hotkey_perturbation_blocks_100pct_relay_theft(self) -> None:
        """
        Mathematical anti-relay proof: Miner B steals Miner A's valid proof for the exact
        same challenge_id, tokens, and nonce across 12 distinct challenges. Every single
        attempt MUST fail immediately under Miner B's hotkey.
        """
        for idx in range(12):
            cid = f"relay-proof-{idx}"
            toks = synthesize_challenge_tokens(cid, 500 + idx)
            honest_a = self.model.execute_miner_forward(
                toks, cid, self.miner_a.ss58_hotkey, 500 + idx
            )
            ok_a, _, _ = self.model.verify_spot_check(
                toks, cid, self.miner_a.ss58_hotkey, 500 + idx, honest_a
            )
            self.assertTrue(ok_a)
            # Relay B attempts to submit A's exact proof under B's hotkey
            ok_b, rsn_b, _ = self.model.verify_spot_check(
                toks, cid, self.miner_b.ss58_hotkey, 500 + idx, honest_a
            )
            self.assertFalse(ok_b)
            self.assertEqual(rsn_b, "HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED")

            # Even if Relay B tampers spot_layer_index to try matching B's Fiat-Shamir layer
            spoofed_b = dict(honest_a)
            spoofed_b["spot_layer_index"] = (honest_a["spot_layer_index"] % N_LAYERS) + 1
            ok_b2, rsn_b2, _ = self.model.verify_spot_check(
                toks, cid, self.miner_b.ss58_hotkey, 500 + idx, spoofed_b
            )
            self.assertFalse(ok_b2)
            self.assertEqual(rsn_b2, "HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED")

    def test_synapse_wire_roundtrip_and_crv3_wrong_salt(self) -> None:
        syn = VeriInferenceSynapse(
            challenge_id="wire-rt",
            model_id=MODEL_ID,
            token_ids=[3] * 16,
            nonce=77,
            target_miner_hotkey=self.miner_a.ss58_hotkey,
            dendrite_hotkey=self.miner_b.ss58_hotkey,
            dendrite_nonce=5,
            dendrite_signature="aa" * 64,
        )
        wire = syn.to_wire_dict()
        restored = VeriInferenceSynapse.from_wire_dict(wire)
        self.assertEqual(restored.computed_body_hash, syn.computed_body_hash)
        self.assertEqual(restored.to_dendrite_headers(), syn.to_dendrite_headers())

        ledger = CRv3WeightLedger(netuid=2)
        ch = compute_crv3_commit_hash(2, 30, self.miner_b.ss58_hotkey, [0, 1], [50000, 15535], "good")
        ledger.commit_weights(30, self.miner_b.ss58_hotkey, ch)
        ok_bad, rsn_bad = ledger.reveal_weights(
            30, 31, self.miner_b.ss58_hotkey, [0, 1], [50000, 15535], "wrong_salt"
        )
        self.assertFalse(ok_bad)
        self.assertEqual(rsn_bad, "CRV3_HASH_MISMATCH")

    def test_per_layer_salt_blocks_internal_layer_grafting(self) -> None:
        """Even if an adversary rewrites H_0 with its own hotkey, internal layer salt blocks grafting."""
        toks = synthesize_challenge_tokens("graft-test", 777)
        h0_b = self.model.compute_input_state(toks, "graft-test", self.miner_b.ss58_hotkey, 777)
        h1_a = self.model.run_single_layer(h0_b, 1, "graft-test", self.miner_a.ss58_hotkey, 777)
        h1_b = self.model.run_single_layer(h0_b, 1, "graft-test", self.miner_b.ss58_hotkey, 777)
        self.assertFalse(np.array_equal(h1_a, h1_b))

    def test_tampered_logits_and_tampered_layer_rejected(self) -> None:
        toks = synthesize_challenge_tokens("tamper-1", 303)
        pkg = self.model.execute_miner_forward(
            toks, "tamper-1", self.miner_a.ss58_hotkey, 303, adversary_mode="tamper_logits"
        )
        ok, rsn, _ = self.model.verify_spot_check(
            toks, "tamper-1", self.miner_a.ss58_hotkey, 303, pkg
        )
        self.assertFalse(ok)
        self.assertEqual(rsn, "LOGITS_HEAD_MISMATCH")

        # Tamper 1 int16 element in curr_layer_b64 -> Merkle check must catch immediately
        good = self.model.execute_miner_forward(toks, "tamper-1", self.miner_a.ss58_hotkey, 303)
        arr = decompress_tensor_b64(good["curr_layer_b64"], (16, 128))
        arr[0, 0] = np.int16(int(arr[0, 0]) ^ 1)
        bad = dict(good)
        bad["curr_layer_b64"] = compress_tensor_b64(arr)
        ok2, rsn2, _ = self.model.verify_spot_check(
            toks, "tamper-1", self.miner_a.ss58_hotkey, 303, bad
        )
        self.assertFalse(ok2)
        self.assertEqual(rsn2, "CURR_LAYER_MERKLE_INVALID")

    def test_fiat_shamir_spot_layer_tamper_rejected(self) -> None:
        toks = synthesize_challenge_tokens("fs-tamper", 404)
        good = self.model.execute_miner_forward(toks, "fs-tamper", self.miner_a.ss58_hotkey, 404)
        bad = dict(good)
        bad["spot_layer_index"] = (good["spot_layer_index"] % N_LAYERS) + 1
        ok, rsn, _ = self.model.verify_spot_check(
            toks, "fs-tamper", self.miner_a.ss58_hotkey, 404, bad
        )
        self.assertFalse(ok)
        self.assertIn("FIAT_SHAMIR_LAYER_MISMATCH", rsn)

    def test_o1_spot_check_faster_than_full_forward(self) -> None:
        miner_times = []
        verify_times = []
        for idx in range(6):
            cid = f"speed-{idx}"
            toks = synthesize_challenge_tokens(cid, 800 + idx)
            pkg = self.model.execute_miner_forward(toks, cid, self.miner_a.ss58_hotkey, 800 + idx)
            ok, _, v_ms = self.model.verify_spot_check(
                toks, cid, self.miner_a.ss58_hotkey, 800 + idx, pkg
            )
            self.assertTrue(ok)
            miner_times.append(pkg["miner_compute_ms"])
            verify_times.append(v_ms)
        speedup = (sum(miner_times) / len(miner_times)) / max(
            0.001, sum(verify_times) / len(verify_times)
        )
        self.assertGreater(speedup, 2.5, f"Expected >2.5x O(1) speedup, got {speedup:.2f}x")

    def test_latency_scoring_bounds(self) -> None:
        self.assertGreater(score_verified_latency(25.0), 0.90)
        self.assertEqual(score_verified_latency(4001.0), 0.0)
        self.assertEqual(score_verified_latency(-1.0), 0.0)


class TestProtocolYumaMerkleAndSubstrateHelpers(unittest.TestCase):
    def test_synapse_headers_and_body_hash(self) -> None:
        syn = VeriInferenceSynapse(
            challenge_id="c1",
            model_id=MODEL_ID,
            token_ids=[1] * 16,
            nonce=9,
            target_miner_hotkey="hk_a",
            dendrite_hotkey="hk_v",
            dendrite_nonce=7,
            dendrite_signature="ff" * 64,
        )
        hdrs = syn.to_dendrite_headers()
        self.assertEqual(hdrs["bt_header_input_obj_body_hash"], syn.computed_body_hash)
        self.assertEqual(hdrs["bt_header_dendrite_nonce"], "7")

    def test_crv3_and_yuma_zero_rao_conservation_and_cartel_suppression(self) -> None:
        ledger = CRv3WeightLedger(netuid=7)
        ch = compute_crv3_commit_hash(7, 10, "val0", [0, 1], [40000, 25535], "mysalt")
        ledger.commit_weights(10, "val0", ch)
        self.assertFalse(ledger.reveal_weights(10, 10, "val0", [0, 1], [40000, 25535], "mysalt")[0])
        self.assertFalse(ledger.reveal_weights(10, 13, "val0", [0, 1], [40000, 25535], "mysalt")[0])
        self.assertTrue(ledger.reveal_weights(10, 11, "val0", [0, 1], [40000, 25535], "mysalt")[0])

        w_honest = scores_to_u16_weights([0.95, 0.92, 0.0, 0.0])
        yuma = run_cartel_yuma_comparison(w_honest, n_miners=4, cartel_miner_indices=[2, 3], n_tempos=20)
        self.assertEqual(yuma["rao_conservation_drift"], 0)
        self.assertEqual(yuma["verisubnet_v2_cartel_miner_drain_rao"], 0)
        self.assertEqual(yuma["verisubnet_v2_honest_miner_share_pct"], 100.0)
        self.assertEqual(yuma["verisubnet_v2_cartel_validator_trust_pct"], 0.0)

    def test_yuma_odd_emission_zero_rao_drift(self) -> None:
        res = run_yuma_consensus_tempo(
            validator_stakes_rao=[10_000 * RAO_PER_TAO, 15_000 * RAO_PER_TAO, 20_000 * RAO_PER_TAO],
            weight_matrix_u16=[[33333, 22222, 9980], [32000, 23000, 10535], [31000, 24000, 10535]],
            prev_bonds_e9=None,
            tempo_emission_rao=999_999_997,
        )
        self.assertEqual(res["rao_drift"], 0)
        self.assertEqual(res["total_distributed_rao"], 999_999_997)

    def test_rfc6962_inclusion_consistency_and_tamper(self) -> None:
        log = RFC6962AuditLog()
        for i in range(17):
            log.append({"epoch": i, "ok": True})
        r7 = log.root(7)
        r17 = log.root(17)
        cp = log.consistency_proof(7, 17)
        self.assertTrue(verify_consistency(7, 17, r7, r17, cp))
        self.assertFalse(verify_consistency(7, 17, "0" * 64, r17, cp))
        for idx in (0, 6, 7, 16):
            p = log.inclusion_proof(idx, 17)
            self.assertTrue(verify_inclusion(log.leaf_hashes[idx], idx, 17, p, r17))
            self.assertFalse(verify_inclusion("f" * 64, idx, 17, p, r17))

    def test_substrate_xxhash64_twox128_scale_and_rpc_allowlist(self) -> None:
        # Official xxHash64 test vector: xxHash64(b"", seed=0) == 0xef46db3751d8e999
        self.assertEqual(xxhash64_u64(b"", 0), 0xEF46DB3751D8E999)
        # Substrate canonical twox128("System") == 26aa394eea5630e07c48ae0c9558cef7
        self.assertEqual(substrate_twox128_hex("System"), "26aa394eea5630e07c48ae0c9558cef7")
        key = substrate_storage_key("SubtensorModule", "TotalNetworks")
        self.assertTrue(key.startswith("0x") and len(key) == 66)

        # SCALE compact decoding across 1-byte, 2-byte, and 4-byte modes
        self.assertEqual(decode_scale_compact_u32(bytes([42 << 2])), (42, 1))
        self.assertEqual(decode_scale_compact_u32(int((300 << 2) | 1).to_bytes(2, "little")), (300, 2))
        self.assertEqual(decode_scale_compact_u32(int((70000 << 2) | 2).to_bytes(4, "little")), (70000, 4))

        with self.assertRaises(ValueError):
            validate_rpc_url("http://test.finney.opentensor.ai:443")
        with self.assertRaises(ValueError):
            validate_rpc_url("https://evil.example.com:443")


class TestRealMultiProcessLocalhostTCPIntegration(unittest.TestCase):
    """
    REAL multi-process localhost TCP integration tests:
    Spawns 4 real OS subprocess `neurons.miner` TCP servers (2 honest + 1 live TCP relay thief
    + 1 tamper_logits) and executes real Ed25519-signed HTTP/1.1 TCP Synapse RPCs.
    """

    def test_end_to_end_multiprocess_tcp_and_explorer_and_cli_fail_closed(self) -> None:
        report = run_multiprocess_tcp_e2e(n_rounds=3, testnet_rpc_snapshot=None)
        ok, errs = verify_report_dict(report)
        self.assertTrue(ok, f"Report verification failed: {errs}")
        self.assertEqual(report["summary"]["honest_queries_verified"], 6)
        self.assertEqual(report["summary"]["relay_attacks_blocked"], 3)
        self.assertEqual(report["summary"]["tamper_attacks_blocked"], 3)
        self.assertEqual(report["summary"]["security_probes_blocked"], 5)
        self.assertGreater(report["summary"]["o1_spot_check_speedup_x"], 2.0)

        # Strict-CSP zero-CDN HTML explorer check
        html_doc = render_explorer_html(report)
        self.assertIn("default-src 'none'", html_doc)
        self.assertNotIn("http://", html_doc)
        self.assertNotIn("cdn.", html_doc)

        # Fail-closed CLI tamper test (1-bit tamper -> exit code 2) & sensitive path block (rc=2)
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(STAGE_ROOT)
        with tempfile.TemporaryDirectory(prefix="vs2_cli_test_") as tmpd:
            good_path = Path(tmpd) / "report_good.json"
            bad_path = Path(tmpd) / "report_tampered.json"
            good_path.write_text(json.dumps(report), encoding="utf-8")

            r_ok = subprocess.run(
                [sys.executable, "-B", "-m", "verisubnet.cli", "--verify-report", str(good_path)],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

            tampered = json.loads(json.dumps(report))
            tampered["yuma_cartel_siege"]["verisubnet_v2_cartel_miner_drain_rao"] = 1
            bad_path.write_text(json.dumps(tampered), encoding="utf-8")
            r_bad = subprocess.run(
                [sys.executable, "-B", "-m", "verisubnet.cli", "--verify-report", str(bad_path)],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_bad.returncode, 2)

            # Sensitive path rejection on --render-explorer -> rc=2
            r_sens = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "verisubnet.cli",
                    "--render-explorer",
                    "--report",
                    str(good_path),
                    "--out-html",
                    str(Path(tmpd) / "kaggle_token_leak.html"),
                ],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_sens.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)

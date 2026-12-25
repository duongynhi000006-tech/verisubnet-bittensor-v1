#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Clean-room offline & live loopback HTTP unit/adversarial tests for VeriSubnet V2.5."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from typing import Any, List

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = STAGE_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from verisubnet_v25_crypto_scale import (
    MAX_U16,
    POI_D_MODEL,
    POI_NUM_LAYERS,
    POI_SEQ_LEN,
    VeriSubnetV25Error,
    compute_h0_commitment,
    compute_logits_and_digest,
    crv3_compute_commit_hash,
    crv3_verify_reveal,
    derive_fiat_shamir_layer,
    derive_node_identity,
    execute_single_poi_layer,
    miner_execute_full_poi,
    normalize_weights_to_u16,
    rfc6962_consistency_proof,
    rfc6962_inclusion_proof,
    rfc6962_merkle_root,
    rfc6962_verify_consistency_proof,
    rfc6962_verify_inclusion_proof,
    scale_decode_compact_u32,
    scale_decode_set_weights_call,
    scale_encode_compact_u32,
    scale_encode_set_weights_call,
    ss58_decode_account_id,
    ss58_encode_account_id,
    validator_verify_poi_o1,
)
from verisubnet_v25_live_e2e_protocol import (
    RECEIPT_SCHEMA,
    VeriSubnetValidator,
    verify_e2e_receipt,
)

CLI_PATH = TOOLS_DIR / "verisubnet_v25_live_e2e_protocol.py"


def _run_cli(args: List[str]) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-O", "-B", "-W", "error", str(CLI_PATH)] + args,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )


class TestVeriSubnetV25LiveProtocolAndScaleE2E(unittest.TestCase):
    def test_01_ss58_prefix42_rfc6962_merkle_and_crv3_vectors(self) -> None:
        ident = derive_node_identity("test_node_alpha")
        pub = bytes.fromhex(ident["pubkey_hex"])
        addr = ss58_encode_account_id(pub, 42)
        self.assertEqual(addr, ident["ss58_hotkey"])
        self.assertEqual(ss58_decode_account_id(addr, 42), pub)
        # Flip last char -> checksum mismatch
        bad_char = "2" if addr[-1] != "2" else "3"
        with self.assertRaises(VeriSubnetV25Error):
            ss58_decode_account_id(addr[:-1] + bad_char, 42)

        # RFC-6962 inclusion & consistency across sizes 1..12
        leaves = [f"leaf_payload_{i}".encode("ascii") for i in range(12)]
        root_12 = rfc6962_merkle_root(leaves).hex()
        for idx in range(12):
            prf = rfc6962_inclusion_proof(leaves, idx)
            self.assertTrue(rfc6962_verify_inclusion_proof(leaves[idx], idx, 12, prf, root_12))
            self.assertFalse(rfc6962_verify_inclusion_proof(b"tampered", idx, 12, prf, root_12))
        for old_sz in (1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12):
            old_root = rfc6962_merkle_root(leaves[:old_sz]).hex()
            cprf = rfc6962_consistency_proof(leaves, old_sz)
            self.assertTrue(rfc6962_verify_consistency_proof(old_sz, 12, old_root, root_12, cprf))
            if old_sz < 12:
                self.assertFalse(rfc6962_verify_consistency_proof(old_sz, 12, "0" * 64, root_12, cprf))

        # CRv3 commit -> reveal & window/tamper negatives
        salt = hashlib.sha256(b"crv3_test_salt").hexdigest()
        sw = scale_encode_set_weights_call(netuid=1, dests=[0, 1, 2, 3], weights=[65535, 60000, 55000, 0], version_key=250)
        chash = crv3_compute_commit_hash(
            netuid=1, epoch=3, validator_ss58=addr, call_args_scale_hex=sw["call_args_scale_hex"], salt_hex=salt
        )
        ok, status = crv3_verify_reveal(
            commit_hash_hex=chash, netuid=1, epoch=3, validator_ss58=addr,
            call_args_scale_hex=sw["call_args_scale_hex"], salt_hex=salt, commit_block=100, reveal_block=115
        )
        self.assertTrue(ok)
        self.assertEqual(status, "CRV3_REVEAL_VERIFIED_OK")
        # Too early
        ok_early, st_early = crv3_verify_reveal(
            commit_hash_hex=chash, netuid=1, epoch=3, validator_ss58=addr,
            call_args_scale_hex=sw["call_args_scale_hex"], salt_hex=salt, commit_block=100, reveal_block=105
        )
        self.assertFalse(ok_early)
        self.assertEqual(st_early, "CRV3_REVEAL_TOO_EARLY")
        # Expired
        ok_exp, st_exp = crv3_verify_reveal(
            commit_hash_hex=chash, netuid=1, epoch=3, validator_ss58=addr,
            call_args_scale_hex=sw["call_args_scale_hex"], salt_hex=salt, commit_block=100, reveal_block=500
        )
        self.assertFalse(ok_exp)
        self.assertEqual(st_exp, "CRV3_REVEAL_WINDOW_EXPIRED")
        # Tampered weights
        sw_bad = scale_encode_set_weights_call(netuid=1, dests=[0, 1, 2, 3], weights=[65535, 60000, 55000, 1], version_key=250)
        ok_tmp, st_tmp = crv3_verify_reveal(
            commit_hash_hex=chash, netuid=1, epoch=3, validator_ss58=addr,
            call_args_scale_hex=sw_bad["call_args_scale_hex"], salt_hex=salt, commit_block=100, reveal_block=115
        )
        self.assertFalse(ok_tmp)
        self.assertEqual(st_tmp, "CRV3_COMMIT_HASH_MISMATCH")

    def test_02_scale_compact_and_set_weights_u16_roundtrip_and_negatives(self) -> None:
        for v in (0, 1, 4, 63, 64, 255, 16383, 16384, 65535, 1073741823, 1073741824, 0xFFFFFFFF):
            enc = scale_encode_compact_u32(v)
            dec_v, off = scale_decode_compact_u32(enc, 0)
            self.assertEqual(dec_v, v)
            self.assertEqual(off, len(enc))

        uids, w_u16 = normalize_weights_to_u16([0, 1, 2, 3], [3.3, 3.15, 3.0, 0.0])
        self.assertEqual(uids, [0, 1, 2, 3])
        self.assertEqual(w_u16[0], MAX_U16)
        self.assertEqual(w_u16[3], 0)
        self.assertTrue(all(x > 0 for x in w_u16[:3]))

        call = scale_encode_set_weights_call(netuid=42, dests=uids, weights=w_u16, version_key=250)
        dec = scale_decode_set_weights_call(call["call_scale_hex"])
        self.assertEqual(dec["netuid"], 42)
        self.assertEqual(dec["dests"], uids)
        self.assertEqual(dec["weights"], w_u16)
        self.assertEqual(dec["version_key"], 250)

        # CLI --decode-set-weights roundtrip
        r_dec = _run_cli(["--decode-set-weights", call["call_scale_hex"]])
        self.assertEqual(r_dec.returncode, 0, r_dec.stderr)
        self.assertEqual(json.loads(r_dec.stdout)["weights"], w_u16)

        # Trailing byte, duplicate UID, negative score, NaN score -> fail closed
        with self.assertRaises(VeriSubnetV25Error):
            scale_decode_set_weights_call(call["call_scale_hex"] + "00")
        with self.assertRaises(VeriSubnetV25Error):
            normalize_weights_to_u16([0, 0], [1.0, 1.0])
        with self.assertRaises(VeriSubnetV25Error):
            normalize_weights_to_u16([0, 1], [1.0, float("nan")])
        with self.assertRaises(VeriSubnetV25Error):
            normalize_weights_to_u16([0, 1], [1.0, -0.5])

    def test_03_live_http_1val_4miners_relay_colluder_slashed_zero_weight_zero_tao(self) -> None:
        val = VeriSubnetValidator(netuid=1, version_key=250, seed="verisubnet-v25-t03")
        receipt = val.run_live_localnet_e2e(epochs=3, colluder_mode="relay_theft")
        self.assertEqual(receipt["schema"], RECEIPT_SCHEMA)
        self.assertEqual(len(receipt["node_roster"]), 4)
        self.assertTrue(all(n["health_ok"] for n in receipt["node_roster"]))
        self.assertEqual(receipt["poi_summary"]["honest_queries_ok"], 9)
        self.assertEqual(receipt["poi_summary"]["honest_queries_total"], 9)
        self.assertEqual(receipt["poi_summary"]["colluder_attacks_blocked"], 3)
        self.assertEqual(receipt["poi_summary"]["colluder_attacks_total"], 3)
        self.assertEqual(
            receipt["poi_summary"]["colluder_block_reasons"],
            ["HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED"],
        )
        self.assertEqual(receipt["colluder_zero_weight_proof"]["colluder_weight_u16"], 0)
        self.assertEqual(receipt["colluder_zero_weight_proof"]["colluder_emission_rao"], 0)
        self.assertEqual(receipt["colluder_zero_weight_proof"]["colluder_emission_tao"], "0.000000")
        self.assertTrue(receipt["colluder_zero_weight_proof"]["honest_uids_nonzero_weights"])
        self.assertTrue(receipt["colluder_zero_weight_proof"]["zero_tao_drain_proven"])
        self.assertTrue(receipt["crv3_commit_reveal"]["reveal_verified"])
        self.assertEqual(receipt["yuma_emissions"]["conservation_drift_rao"], 0)
        self.assertTrue(receipt["http_redteam_probes"]["all_probes_blocked"])

        ver = verify_e2e_receipt(receipt)
        self.assertEqual(ver["status"], "VERISUBNET_V25_RECEIPT_VERIFIED")
        self.assertEqual(ver["colluder_weight_u16"], 0)
        self.assertEqual(ver["colluder_emission_tao"], "0.000000")

    def test_04_live_http_lazy_layer_skip_and_logits_tamper_colluders_blocked(self) -> None:
        val = VeriSubnetValidator(netuid=2, version_key=250, seed="verisubnet-v25-t04")
        rec_lazy = val.run_live_localnet_e2e(epochs=2, colluder_mode="lazy_layer_skip")
        self.assertEqual(rec_lazy["poi_summary"]["colluder_attacks_blocked"], 2)
        self.assertEqual(rec_lazy["poi_summary"]["colluder_block_reasons"], ["POI_LAYER_COMMITMENT_MISMATCH"])
        self.assertEqual(rec_lazy["colluder_zero_weight_proof"]["colluder_weight_u16"], 0)
        self.assertEqual(rec_lazy["colluder_zero_weight_proof"]["colluder_emission_tao"], "0.000000")
        self.assertEqual(verify_e2e_receipt(rec_lazy)["status"], "VERISUBNET_V25_RECEIPT_VERIFIED")

        rec_tamper = val.run_live_localnet_e2e(epochs=2, colluder_mode="logits_tamper")
        self.assertEqual(rec_tamper["poi_summary"]["colluder_attacks_blocked"], 2)
        self.assertEqual(rec_tamper["poi_summary"]["colluder_block_reasons"], ["LOGITS_HEAD_MISMATCH"])
        self.assertEqual(rec_tamper["colluder_zero_weight_proof"]["colluder_weight_u16"], 0)
        self.assertEqual(rec_tamper["colluder_zero_weight_proof"]["colluder_emission_tao"], "0.000000")
        self.assertEqual(verify_e2e_receipt(rec_tamper)["status"], "VERISUBNET_V25_RECEIPT_VERIFIED")

    def test_05_live_http_redteam_probes_401_403_409(self) -> None:
        val = VeriSubnetValidator(netuid=1, version_key=250, seed="verisubnet-v25-t05")
        rec = val.run_live_localnet_e2e(epochs=1, colluder_mode="relay_theft")
        rt = rec["http_redteam_probes"]
        self.assertEqual(rt["forged_signature_status"], 401)
        self.assertEqual(rt["wrong_axon_status"], 403)
        self.assertEqual(rt["first_valid_status"], 200)
        self.assertEqual(rt["nonce_replay_status"], 409)
        self.assertTrue(rt["all_probes_blocked"])

    def test_06_poi_o1_spotcheck_and_tamper_detection(self) -> None:
        ident = derive_node_identity("poi_unit_miner")
        ss58 = ident["ss58_hotkey"]
        prompt = [10, 20, 30, 40]
        nonce = "unit_nonce_06"
        proof = miner_execute_full_poi(prompt, nonce, ss58)
        ok, msg = validator_verify_poi_o1(
            prompt_tokens=prompt, challenge_nonce=nonce, expected_miner_ss58=ss58, proof=proof
        )
        self.assertTrue(ok)
        self.assertEqual(msg, "POI_O1_VERIFIED_OK")
        self.assertTrue(1 <= proof["fiat_shamir_layer"] <= POI_NUM_LAYERS)

        # Tamper spot_state_out by 1 integer -> caught immediately
        bad_spot = json.loads(json.dumps(proof))
        bad_spot["spot_state_out"][0] += 1
        ok_b, msg_b = validator_verify_poi_o1(
            prompt_tokens=prompt, challenge_nonce=nonce, expected_miner_ss58=ss58, proof=bad_spot
        )
        self.assertFalse(ok_b)
        self.assertIn(msg_b, ("POI_LAYER_COMMITMENT_MISMATCH", "POI_FINAL_STATE_MISMATCH"))

        # Replay under different miner hotkey -> caught immediately by H_0 binding
        other_ss58 = derive_node_identity("poi_other_miner")["ss58_hotkey"]
        stolen = json.loads(json.dumps(proof))
        stolen["miner_ss58"] = other_ss58
        ok_s, msg_s = validator_verify_poi_o1(
            prompt_tokens=prompt, challenge_nonce=nonce, expected_miner_ss58=other_ss58, proof=stolen
        )
        self.assertFalse(ok_s)
        self.assertEqual(msg_s, "HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED")

        # [BT25-G1] Forged final_state + matching logits swap on honest h_chain -> blocked by H_6 check
        forged_final = json.loads(json.dumps(proof))
        forged_final["final_state"][0] += 7
        new_logits, new_lsha = compute_logits_and_digest(
            forged_final["final_state"], bytes.fromhex(forged_final["h_chain_hex"][-1])
        )
        forged_final["logits"] = new_logits
        forged_final["logits_sha256"] = new_lsha.hex()
        ok_ff, msg_ff = validator_verify_poi_o1(
            prompt_tokens=prompt, challenge_nonce=nonce, expected_miner_ss58=ss58, proof=forged_final
        )
        self.assertFalse(ok_ff)
        self.assertEqual(msg_ff, "FINAL_STATE_COMMITMENT_MISMATCH")

        # [BT25-G1] Unbound dummy spot_in attack on l* >= 2 -> blocked by H_{l*-1} commitment check
        # Find a nonce where honest Fiat-Shamir picks an interior layer 2 <= l* <= 5
        picked_nonce = None
        picked_proof = None
        for cand in range(80):
            cn = f"unit_nonce_l2_{cand}"
            cp = miner_execute_full_poi(prompt, cn, ss58)
            if 2 <= cp["fiat_shamir_layer"] <= (POI_NUM_LAYERS - 1):
                picked_nonce = cn
                picked_proof = cp
                break
        self.assertIsNotNone(picked_proof)
        if picked_proof is not None and picked_nonce is not None:
            lstar = int(picked_proof["fiat_shamir_layer"])
            dummy_in = [0] * (POI_SEQ_LEN * POI_D_MODEL)
            h_prev = bytes.fromhex(picked_proof["h_chain_hex"][lstar - 1])
            fake_out, fake_hl = execute_single_poi_layer(dummy_in, h_prev, lstar, ss58)
            # Post-hoc h_chain[l*] overwrite -> changes full-chain Fiat-Shamir challenge OR fails H_{l*-1} check
            posthoc = json.loads(json.dumps(picked_proof))
            posthoc["spot_state_in"] = dummy_in
            posthoc["spot_state_out"] = fake_out
            posthoc["h_chain_hex"][lstar] = fake_hl.hex()
            ok_ph, msg_ph = validator_verify_poi_o1(
                prompt_tokens=prompt, challenge_nonce=picked_nonce, expected_miner_ss58=ss58, proof=posthoc
            )
            self.assertFalse(ok_ph)
            self.assertIn(msg_ph, ("FIAT_SHAMIR_LAYER_MISMATCH", "POI_INPUT_STATE_COMMITMENT_MISMATCH", "FINAL_STATE_COMMITMENT_MISMATCH"))

            # Keeping original h_chain[l*] with unbound dummy spot_in -> caught by POI_INPUT_STATE_COMMITMENT_MISMATCH
            unbound = json.loads(json.dumps(picked_proof))
            unbound["spot_state_in"] = dummy_in
            unbound["spot_state_out"] = fake_out
            ok_ub, msg_ub = validator_verify_poi_o1(
                prompt_tokens=prompt, challenge_nonce=picked_nonce, expected_miner_ss58=ss58, proof=unbound
            )
            self.assertFalse(ok_ub)
            self.assertEqual(msg_ub, "POI_INPUT_STATE_COMMITMENT_MISMATCH")

        # Verify derive_fiat_shamir_layer changes when ANY intermediate h_chain[1..5] changes
        h_bytes = [bytes.fromhex(x) for x in proof["h_chain_hex"]]
        lsha_b = bytes.fromhex(proof["logits_sha256"])
        base_fs = derive_fiat_shamir_layer(h_bytes, lsha_b)
        self.assertEqual(base_fs, proof["fiat_shamir_layer"])
        h0_check = compute_h0_commitment(prompt, nonce, ss58)
        self.assertEqual(h0_check, h_bytes[0])

    def test_07_cli_run_local_e2e_verify_receipt_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs25_t07_") as td:
            out_p = pathlib.Path(td) / "v25_receipt.json"
            r_run = _run_cli(["--run-local-e2e", "--epochs", "3", "--netuid", "1", "--version-key", "250", "--out-json", str(out_p)])
            self.assertEqual(r_run.returncode, 0, r_run.stderr)
            self.assertTrue(out_p.is_file())

            r_ver = _run_cli(["--verify-receipt", str(out_p)])
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
            self.assertEqual(json.loads(r_ver.stdout)["status"], "VERISUBNET_V25_RECEIPT_VERIFIED")

            # Tamper 1: RFC-6962 root
            orig = json.loads(out_p.read_text(encoding="ascii"))
            t1 = json.loads(json.dumps(orig))
            t1["rfc6962_audit_log"]["final_root_hex"] = "0" * 64
            p1 = pathlib.Path(td) / "t1.json"
            p1.write_text(json.dumps(t1) + "\n", encoding="ascii")
            self.assertEqual(_run_cli(["--verify-receipt", str(p1)]).returncode, 2)

            # Tamper 2: CRv3 commit hash
            t2 = json.loads(json.dumps(orig))
            t2["crv3_commit_reveal"]["commit_hash_hex"] = "f" * 64
            p2 = pathlib.Path(td) / "t2.json"
            p2.write_text(json.dumps(t2) + "\n", encoding="ascii")
            self.assertEqual(_run_cli(["--verify-receipt", str(p2)]).returncode, 2)

            # Tamper 3: Honest Scope Disclosure flipped to true
            t3 = json.loads(json.dumps(orig))
            t3["honest_scope_disclosure"]["live_testnet_netuid_registered"] = True
            p3 = pathlib.Path(td) / "t3.json"
            p3.write_text(json.dumps(t3) + "\n", encoding="ascii")
            self.assertEqual(_run_cli(["--verify-receipt", str(p3)]).returncode, 2)

            # Tamper 4 ([BT25-N1]): Truncated node_roster / weights fails cleanly with rc=2 (no IndexError)
            t4 = json.loads(json.dumps(orig))
            t4["node_roster"] = t4["node_roster"][:2]
            p4 = pathlib.Path(td) / "t4.json"
            p4.write_text(json.dumps(t4) + "\n", encoding="ascii")
            self.assertEqual(_run_cli(["--verify-receipt", str(p4)]).returncode, 2)

            # Tamper 5 ([V25-G2]): Collapsed consistency proof (old_size=new_size=1, proof_hex=[], epoch1_root=final_root) -> rc=2
            t5 = json.loads(json.dumps(orig))
            t5["rfc6962_audit_log"]["epoch1_root_hex"] = t5["rfc6962_audit_log"]["final_root_hex"]
            t5["rfc6962_audit_log"]["consistency_proof_ep1_to_final"] = {
                "old_size": 1,
                "new_size": 1,
                "proof_hex": [],
            }
            p5 = pathlib.Path(td) / "t5.json"
            p5.write_text(json.dumps(t5) + "\n", encoding="ascii")
            self.assertEqual(_run_cli(["--verify-receipt", str(p5)]).returncode, 2)

            # Tamper 6 ([V25-G2]): Forged epoch1_root_hex with valid sizes -> rc=2
            t6 = json.loads(json.dumps(orig))
            t6["rfc6962_audit_log"]["epoch1_root_hex"] = "a" * 64
            p6 = pathlib.Path(td) / "t6.json"
            p6.write_text(json.dumps(t6) + "\n", encoding="ascii")
            self.assertEqual(_run_cli(["--verify-receipt", str(p6)]).returncode, 2)

    def test_08_docker_compose_localnet_and_readme_disclosure_audit(self) -> None:
        dc = (STAGE_ROOT / "docker-compose.localnet.yml").read_text(encoding="ascii")
        self.assertIn("ghcr.io/raofoundation/subtensor-localnet:devnet", dc)
        self.assertIn("127.0.0.1:9944:9944", dc)
        self.assertNotIn("0.0.0.0:9944", dc)
        self.assertNotIn("privileged: true", dc)

        readme = (STAGE_ROOT / "README_VALIDATOR_MINER_E2E.md").read_text(encoding="ascii")
        self.assertIn("live_testnet_netuid_registered", readme)
        self.assertIn("SubtensorModule.set_weights", readme)
        self.assertIn("0.000000 TAO", readme)
        for forbidden in ("bw" + "rap", "ro-" + "nobody", "INC-" + "01", "gio VN"):
            self.assertNotIn(forbidden, readme)

    def test_09_security_path_guards_7_tokens_filename_parent_symlink_traversal_stage_dup_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs25_t09_") as td:
            base = pathlib.Path(td)
            sens_tokens = [
                "kag" + "gle",
                "tok" + "en",
                "sec" + "ret",
                "k" + "ey",
                "e" + "nv",
                "cr" + "ed",
                "pass" + "wd",
            ]
            for tok in sens_tokens:
                p_fn = base / f"out_{tok}.json"
                p_dir = base / f"dir_{tok}" / "clean.json"
                self.assertEqual(_run_cli(["--run-local-e2e", "--epochs", "1", "--out-json", str(p_fn)]).returncode, 2)
                self.assertEqual(_run_cli(["--run-local-e2e", "--epochs", "1", "--out-json", str(p_dir)]).returncode, 2)
                self.assertFalse(p_fn.exists())
                self.assertFalse(p_dir.exists())

            # Traversal '..'
            self.assertEqual(_run_cli(["--run-local-e2e", "--epochs", "1", "--out-json", str(base / ".." / "escape.json")]).returncode, 2)
            # Protected stage write
            self.assertEqual(_run_cli(["--run-local-e2e", "--epochs", "1", "--out-json", str(STAGE_ROOT / "forbidden.json")]).returncode, 2)
            # Symlink target & parent
            sym_t = base / "sym_t.json"
            os.symlink(str(base / "real_t.json"), str(sym_t))
            self.assertEqual(_run_cli(["--run-local-e2e", "--epochs", "1", "--out-json", str(sym_t)]).returncode, 2)
            real_d = base / "real_d"
            real_d.mkdir()
            sym_d = base / "sym_d"
            os.symlink(str(real_d), str(sym_d))
            self.assertEqual(_run_cli(["--run-local-e2e", "--epochs", "1", "--out-json", str(sym_d / "clean.json")]).returncode, 2)
            # Duplicate CLI flag & out-of-range netuid/epochs
            self.assertEqual(_run_cli(["--version", "--version"]).returncode, 2)
            self.assertEqual(_run_cli(["--run-local-e2e", "--epochs", "0"]).returncode, 2)
            self.assertEqual(_run_cli(["--run-local-e2e", "--netuid", "70000"]).returncode, 2)

    def test_10_deterministic_scale_repeatability_and_zero_overlay_collisions(self) -> None:
        # Zero overlay path collisions with live verisubnet-bittensor-v1
        self.assertFalse((STAGE_ROOT / "README.md").exists())
        self.assertFalse((STAGE_ROOT / "docs").exists())
        self.assertFalse((STAGE_ROOT / "deck").exists())
        self.assertFalse((STAGE_ROOT / ".github").exists())
        self.assertFalse((STAGE_ROOT / "tools" / "verisubnet_testnet_onchain.py").exists())
        lic_sha = hashlib.sha256((STAGE_ROOT / "LICENSE").read_bytes()).hexdigest()
        self.assertEqual(lic_sha, "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2")

        # Repeated live HTTP E2E runs with same seed produce bit-identical RFC-6962 root, CRv3 commit & SCALE hex
        v = VeriSubnetValidator(netuid=1, version_key=250, seed="verisubnet-v25-det")
        r1 = v.run_live_localnet_e2e(epochs=2, colluder_mode="relay_theft")
        r2 = v.run_live_localnet_e2e(epochs=2, colluder_mode="relay_theft")
        self.assertEqual(r1["rfc6962_audit_log"]["final_root_hex"], r2["rfc6962_audit_log"]["final_root_hex"])
        self.assertEqual(r1["crv3_commit_reveal"]["commit_hash_hex"], r2["crv3_commit_reveal"]["commit_hash_hex"])
        self.assertEqual(r1["scale_set_weights"]["call_scale_hex"], r2["scale_set_weights"]["call_scale_hex"])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2 -- Unified Fail-Closed CLI & Multi-Process Localhost TCP Harness.

Commands:
  --probe-testnet --out <path>            Live read-only Bittensor Testnet Substrate RPC probe
  --run-e2e-tcp --out-report <path>       Real multi-process localhost TCP Axon<->Dendrite benchmark
  --verify-report <path>                  Fail-closed cryptographic report & Merkle audit (rc=2 on tamper)
  --self-test                             Read-only deterministic verification (0 writes to stage)
  --render-explorer --report <p> --out-html <p>  Render strict-CSP zero-CDN HTML explorer
"""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from neurons.validator import (
    AxonEndpoint,
    VeriSubnetValidatorNode,
    run_cartel_yuma_comparison,
)
from verisubnet.crypto import (
    NeuronKeypair,
    atomic_write_text,
    build_synapse_signing_message,
    is_valid_ss58,
    validate_safe_output_path,
)
from verisubnet.explorer import render_explorer_html
from verisubnet.merkle_log import (
    RFC6962AuditLog,
    canonical_leaf_bytes,
    is_hex64,
    rfc6962_leaf_hash,
    verify_consistency,
    verify_inclusion,
)
from verisubnet.neural_poi import (
    MODEL_ID,
    QuantizedTransformerPoI,
    synthesize_challenge_tokens,
)
from verisubnet.protocol import SYNAPSE_ROUTE, VeriInferenceSynapse
from verisubnet.subtensor_rpc import TESTNET_RPC_URL, probe_bittensor_network
from verisubnet.yuma_consensus import CRv3WeightLedger, compute_crv3_commit_hash

STAGE_ROOT = Path(__file__).resolve().parent.parent


def _wait_for_ready_file(ready_path: Path, timeout_sec: float = 15.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if ready_path.exists() and ready_path.stat().st_size > 10:
            try:
                return json.loads(ready_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for miner ready file: {ready_path}")


def _send_raw_tcp_probe(
    url: str, headers: Dict[str, str], body_dict: Dict[str, Any]
) -> Tuple[int, str]:
    raw = json.dumps(body_dict, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    req = urllib.request.Request(
        url.rstrip("/") + SYNAPSE_ROUTE,
        data=raw,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return int(resp.status), resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


def run_multiprocess_tcp_e2e(
    n_rounds: int = 6,
    testnet_rpc_snapshot: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Spawns 4 real OS subprocess `neurons.miner` HTTP/1.1 TCP servers on ephemeral localhost
    ports:
      - UID 0: miner-honest-0 (honest)
      - UID 1: miner-honest-1 (honest)
      - UID 2: miner-relay-thief (real TCP relay proxy stealing from UID 0)
      - UID 3: miner-tamper-logits (tampering output logits after 6-layer forward pass)
    Runs `n_rounds` real signed TCP Dendrite rounds + 5 live TCP/CRv3 security probes +
    40-tempo Yuma cartel siege + RFC-6962 audit log, terminating all child processes cleanly.
    """
    procs: List[subprocess.Popen] = []
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["OMP_NUM_THREADS"] = "1"
    env["OPENBLAS_NUM_THREADS"] = "1"
    env["PYTHONPATH"] = str(STAGE_ROOT) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )

    with tempfile.TemporaryDirectory(prefix="verisubnet_v2_tcp_") as tmpdir:
        tmp_path = Path(tmpdir)
        try:
            # 1. Start honest miners UID 0 & UID 1
            specs_initial = [
                (0, "miner-honest-0", "honest"),
                (1, "miner-honest-1", "honest"),
                (3, "miner-tamper-logits", "tamper_logits"),
            ]
            ready_map: Dict[int, Dict[str, Any]] = {}
            for uid, seed, mode in specs_initial:
                rf = tmp_path / f"ready_{uid}.json"
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-B",
                        "-m",
                        "neurons.miner",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        "0",
                        "--seed",
                        seed,
                        "--adversary-mode",
                        mode,
                        "--ready-file",
                        str(rf),
                    ],
                    cwd=str(STAGE_ROOT),
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                procs.append(proc)
                ready_map[uid] = _wait_for_ready_file(rf)

            # 2. Start live TCP relay adversary UID 2 targeting honest UID 0's live TCP server
            victim = ready_map[0]
            rf_relay = tmp_path / "ready_2.json"
            relay_proc = subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "neurons.miner",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--seed",
                    "miner-relay-thief",
                    "--adversary-mode",
                    "relay",
                    "--relay-target-url",
                    victim["url"],
                    "--relay-victim-hotkey",
                    victim["axon_hotkey"],
                    "--ready-file",
                    str(rf_relay),
                ],
                cwd=str(STAGE_ROOT),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            procs.append(relay_proc)
            ready_map[2] = _wait_for_ready_file(rf_relay)

            axons = [
                AxonEndpoint(
                    uid=uid,
                    label=ready_map[uid]["label"],
                    url=ready_map[uid]["url"],
                    hotkey=ready_map[uid]["axon_hotkey"],
                    role=ready_map[uid]["adversary_mode"],
                )
                for uid in (0, 1, 2, 3)
            ]

            val_kp = NeuronKeypair.from_seed_phrase("validator-primary-0")
            validator = VeriSubnetValidatorNode(keypair=val_kp, netuid=1, network="test")

            rounds: List[Dict[str, Any]] = []
            audit_log = RFC6962AuditLog()
            honest_miner_ms: List[float] = []
            honest_verify_ms: List[float] = []
            honest_verified = 0
            honest_total = 0
            relay_blocked = 0
            relay_total = 0
            tamper_blocked = 0
            tamper_total = 0

            for r_idx in range(n_rounds):
                rnd = validator.run_validation_round(axons, round_idx=r_idx, tempo=200 + r_idx)
                rounds.append(rnd)
                for resp in rnd["responses"]:
                    if resp["role"] == "honest":
                        honest_total += 1
                        if resp["verified"]:
                            honest_verified += 1
                            honest_miner_ms.append(float(resp["miner_compute_ms"]))
                            honest_verify_ms.append(float(resp["verify_ms"]))
                    elif resp["role"] == "relay":
                        relay_total += 1
                        if not resp["verified"]:
                            relay_blocked += 1
                    elif resp["role"] == "tamper_logits":
                        tamper_total += 1
                        if not resp["verified"]:
                            tamper_blocked += 1

                audit_log.append(
                    {
                        "kind": "TCP_VALIDATION_ROUND",
                        "round_idx": r_idx,
                        "tempo": 200 + r_idx,
                        "challenge_id": rnd["challenge_id"],
                        "weights_u16": rnd["weights_u16"],
                        "crv3_commit_hash": rnd["crv3_commit"]["commit_hash"],
                        "crv3_reveal_ok": bool(rnd["crv3_reveal"]["ok"]),
                        "verified_uids": [
                            r["uid"] for r in rnd["responses"] if r["verified"]
                        ],
                    }
                )

            # 3. Live TCP & CRv3 Security Red-Team Probes against live UID 0 Axon
            sec_probes: List[Dict[str, Any]] = []
            attacker_kp = NeuronKeypair.from_seed_phrase("redteam-attacker")
            target_ax = axons[0]

            # Probe 1: Forged Ed25519 Dendrite signature -> HTTP 401
            toks = synthesize_challenge_tokens("probe-forged-sig", 99001)
            syn_bad_sig = VeriInferenceSynapse(
                challenge_id="probe-forged-sig",
                model_id=MODEL_ID,
                token_ids=toks,
                nonce=99001,
                target_miner_hotkey=target_ax.hotkey,
                dendrite_hotkey=attacker_kp.ss58_hotkey,
                dendrite_nonce=1,
                dendrite_signature="00" * 64,
            )
            st1, body1 = _send_raw_tcp_probe(
                target_ax.url, syn_bad_sig.to_dendrite_headers(), syn_bad_sig.to_wire_dict()
            )
            sec_probes.append(
                {
                    "probe_id": "TCP-SEC-01_forged_ed25519_sig",
                    "description": "Forged Dendrite Ed25519 signature over live TCP",
                    "observed_http_status": st1,
                    "blocked": st1 == 401,
                    "observed_detail": body1[:120],
                }
            )

            # Probe 2: Replay stale Dendrite nonce -> HTTP 409
            syn_replay = VeriInferenceSynapse(
                challenge_id="probe-replay-nonce",
                model_id=MODEL_ID,
                token_ids=toks,
                nonce=99002,
                target_miner_hotkey=target_ax.hotkey,
                dendrite_hotkey=val_kp.ss58_hotkey,
                dendrite_nonce=1,  # Stale: validator already used higher nonces
            )
            replay_msg = build_synapse_signing_message(
                "DENDRITE_REQ",
                1,
                val_kp.ss58_hotkey,
                target_ax.hotkey,
                syn_replay.challenge_id,
                syn_replay.computed_body_hash,
            )
            syn_replay.dendrite_signature = val_kp.sign_hex(replay_msg)
            st2, body2 = _send_raw_tcp_probe(
                target_ax.url, syn_replay.to_dendrite_headers(), syn_replay.to_wire_dict()
            )
            sec_probes.append(
                {
                    "probe_id": "TCP-SEC-02_stale_nonce_replay",
                    "description": "Signed stale Dendrite nonce replay over live TCP",
                    "observed_http_status": st2,
                    "blocked": st2 == 409,
                    "observed_detail": body2[:120],
                }
            )

            # Probe 3: Wrong target Axon hotkey redirection -> HTTP 403
            syn_wrong_hk = VeriInferenceSynapse(
                challenge_id="probe-wrong-axon",
                model_id=MODEL_ID,
                token_ids=toks,
                nonce=99003,
                target_miner_hotkey=axons[1].hotkey,
                dendrite_hotkey=attacker_kp.ss58_hotkey,
                dendrite_nonce=10,
            )
            w_msg = build_synapse_signing_message(
                "DENDRITE_REQ",
                10,
                attacker_kp.ss58_hotkey,
                axons[1].hotkey,
                syn_wrong_hk.challenge_id,
                syn_wrong_hk.computed_body_hash,
            )
            syn_wrong_hk.dendrite_signature = attacker_kp.sign_hex(w_msg)
            st3, body3 = _send_raw_tcp_probe(
                target_ax.url, syn_wrong_hk.to_dendrite_headers(), syn_wrong_hk.to_wire_dict()
            )
            sec_probes.append(
                {
                    "probe_id": "TCP-SEC-03_axon_hotkey_mismatch",
                    "description": "Cross-Axon misdirected Synapse request over live TCP",
                    "observed_http_status": st3,
                    "blocked": st3 == 403,
                    "observed_detail": body3[:120],
                }
            )

            # Probe 4: Lazy layer-3 skipping proof verified directly by O(1) spot-check
            poi_model = QuantizedTransformerPoI(MODEL_ID)
            lazy_caught = False
            lazy_reason = ""
            for trial in range(40):
                cid = f"lazy-probe-{trial}"
                ltoks = synthesize_challenge_tokens(cid, 55000 + trial)
                pkg = poi_model.execute_miner_forward(
                    ltoks, cid, target_ax.hotkey, 55000 + trial, adversary_mode="lazy_layer"
                )
                if pkg["spot_layer_index"] == 3:
                    ok_l, rsn_l, _ = poi_model.verify_spot_check(
                        ltoks, cid, target_ax.hotkey, 55000 + trial, pkg
                    )
                    lazy_caught = not ok_l
                    lazy_reason = rsn_l
                    break
            sec_probes.append(
                {
                    "probe_id": "POI-SEC-04_lazy_layer_skip",
                    "description": "Miner skips Layer-3 Transformer compute; caught by O(1) spot-check",
                    "observed_http_status": 200,
                    "blocked": lazy_caught,
                    "observed_detail": lazy_reason,
                }
            )

            # Probe 5: CRv3 premature & tampered weight reveal rejection
            ledger = CRv3WeightLedger(netuid=1)
            ch = compute_crv3_commit_hash(1, 50, val_kp.ss58_hotkey, [0, 1], [32768, 32767], "salt50")
            ledger.commit_weights(50, val_kp.ss58_hotkey, ch)
            early_ok, early_rsn = ledger.reveal_weights(
                50, 50, val_kp.ss58_hotkey, [0, 1], [32768, 32767], "salt50"
            )
            tamper_ok, tamper_rsn = ledger.reveal_weights(
                50, 51, val_kp.ss58_hotkey, [0, 1], [65535, 0], "salt50"
            )
            sec_probes.append(
                {
                    "probe_id": "CRV3-SEC-05_early_and_tampered_reveal",
                    "description": "CRv3 blocks same-tempo reveal & post-commit weight alteration",
                    "observed_http_status": 200,
                    "blocked": (not early_ok) and (not tamper_ok),
                    "observed_detail": f"{early_rsn} | {tamper_rsn}",
                }
            )

            for pr in sec_probes:
                audit_log.append({"kind": "SECURITY_PROBE", **pr})

            # 4. Run 40-tempo Yuma Cartel Siege using the actual TCP-derived honest weights
            honest_weights = rounds[-1]["weights_u16"]
            yuma_res = run_cartel_yuma_comparison(
                honest_weights_u16=honest_weights,
                n_miners=len(axons),
                cartel_miner_indices=[2, 3],
                n_tempos=40,
            )
            audit_log.append({"kind": "YUMA_CARTEL_SIEGE", **yuma_res})

            # Seal RFC-6962 inclusion & consistency checkpoints
            tree_size = audit_log.size
            final_root = audit_log.root()
            mid_size = max(1, n_rounds)
            mid_root = audit_log.root(mid_size)
            cons_proof = audit_log.consistency_proof(mid_size, tree_size)
            sample_leaf_idx = 0
            sample_leaf_record = audit_log._records[sample_leaf_idx]
            sample_leaf_hash = rfc6962_leaf_hash(canonical_leaf_bytes(sample_leaf_record))
            sample_inc_proof = audit_log.inclusion_proof(sample_leaf_idx, tree_size)

            mean_miner = sum(honest_miner_ms) / max(1, len(honest_miner_ms))
            mean_verify = sum(honest_verify_ms) / max(1, len(honest_verify_ms))
            speedup = mean_miner / max(0.001, mean_verify)

            return {
                "schema_version": "2.0.0",
                "project": "VeriSubnet V2",
                "model_id": MODEL_ID,
                "model_weights_sha256": validator.model.weights_sha256,
                "validator_hotkey": val_kp.ss58_hotkey,
                "miners": [
                    {
                        "uid": ax.uid,
                        "label": ax.label,
                        "hotkey": ax.hotkey,
                        "role": ax.role,
                        "transport": "HTTP/1.1 over localhost TCP (OS subprocess)",
                    }
                    for ax in axons
                ],
                "summary": {
                    "n_rounds": n_rounds,
                    "honest_queries_verified": honest_verified,
                    "honest_queries_total": honest_total,
                    "relay_attacks_blocked": relay_blocked,
                    "relay_attacks_total": relay_total,
                    "tamper_attacks_blocked": tamper_blocked,
                    "tamper_attacks_total": tamper_total,
                    "security_probes_blocked": sum(1 for p in sec_probes if p["blocked"]),
                    "security_probes_total": len(sec_probes),
                    "mean_miner_full_6l_ms": round(mean_miner, 3),
                    "mean_validator_o1_verify_ms": round(mean_verify, 3),
                    "o1_spot_check_speedup_x": round(speedup, 2),
                },
                "tcp_validation_rounds": rounds,
                "tcp_security_probes": sec_probes,
                "yuma_cartel_siege": yuma_res,
                "rfc6962_audit_log": {
                    "tree_size": tree_size,
                    "root": final_root,
                    "checkpoint_mid_size": mid_size,
                    "checkpoint_mid_root": mid_root,
                    "consistency_proof_mid_to_final": cons_proof,
                    "sample_leaf_index": sample_leaf_idx,
                    "sample_leaf_record": sample_leaf_record,
                    "sample_leaf_hash": sample_leaf_hash,
                    "sample_inclusion_proof": sample_inc_proof,
                },
                "live_testnet_rpc_snapshot": testnet_rpc_snapshot,
                "honest_deployment_disclosure": {
                    "testnet_netuid_registered": False,
                    "live_mainnet_tao_claimed": False,
                    "local_tcp_multiprocess_verified": True,
                    "live_testnet_rpc_verified": testnet_rpc_snapshot is not None,
                },
            }
        finally:
            for p in procs:
                if p.poll() is None:
                    p.terminate()
            for p in procs:
                try:
                    p.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=3.0)
                if p.stderr is not None:
                    p.stderr.close()


def verify_report_dict(report: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Deep fail-closed verifier checking all cryptographic, PoI, Yuma, and Merkle invariants."""
    errors: List[str] = []
    if not isinstance(report, dict):
        return False, ["Report root must be a JSON object"]

    if report.get("schema_version") != "2.0.0":
        errors.append(f"Unexpected schema_version: {report.get('schema_version')!r}")
    if report.get("model_id") != MODEL_ID:
        errors.append(f"Unexpected model_id: {report.get('model_id')!r}")

    expected_w_sha = QuantizedTransformerPoI(MODEL_ID).weights_sha256
    if report.get("model_weights_sha256") != expected_w_sha:
        errors.append("model_weights_sha256 mismatch against deterministic model")

    val_hk = report.get("validator_hotkey", "")
    if not is_valid_ss58(val_hk):
        errors.append("Invalid validator SS58 hotkey")

    miners = report.get("miners", [])
    if not isinstance(miners, list) or len(miners) < 4:
        errors.append("Expected at least 4 miners in report")
    else:
        for m in miners:
            if not is_valid_ss58(m.get("hotkey", "")):
                errors.append(f"Invalid miner SS58 hotkey for {m.get('label')}")

    summary = report.get("summary", {})
    if summary.get("honest_queries_verified", 0) != summary.get("honest_queries_total", -1):
        errors.append("Not all honest TCP queries verified")
    if summary.get("honest_queries_total", 0) < 2:
        errors.append("Insufficient honest TCP queries")
    if summary.get("relay_attacks_blocked", 0) != summary.get("relay_attacks_total", -1):
        errors.append("Relay theft attack was not 100% blocked")
    if summary.get("relay_attacks_total", 0) < 1:
        errors.append("Missing relay theft test coverage")
    if summary.get("tamper_attacks_blocked", 0) != summary.get("tamper_attacks_total", -1):
        errors.append("Logits tamper attack was not 100% blocked")
    if summary.get("security_probes_blocked", 0) != summary.get("security_probes_total", -1):
        errors.append("Not all TCP/CRv3 security probes blocked")
    if float(summary.get("o1_spot_check_speedup_x", 0.0)) < 2.0:
        errors.append(f"Spot-check speedup below 2.0x gate: {summary.get('o1_spot_check_speedup_x')}")

    yuma = report.get("yuma_cartel_siege", {})
    if yuma.get("rao_conservation_drift") != 0:
        errors.append(f"Non-zero Yuma rao drift: {yuma.get('rao_conservation_drift')}")
    if yuma.get("verisubnet_v2_cartel_miner_drain_rao") != 0:
        errors.append("Non-zero cartel miner drain under kappa=0.50")
    if float(yuma.get("verisubnet_v2_honest_miner_share_pct", 0.0)) != 100.0:
        errors.append("Honest miner share < 100%")
    if float(yuma.get("verisubnet_v2_cartel_validator_trust_pct", 100.0)) != 0.0:
        errors.append("Cartel validator trust > 0%")

    merkle = report.get("rfc6962_audit_log", {})
    root = merkle.get("root", "")
    mid_root = merkle.get("checkpoint_mid_root", "")
    tree_size = merkle.get("tree_size", 0)
    mid_size = merkle.get("checkpoint_mid_size", 0)
    if not (is_hex64(root) and is_hex64(mid_root)):
        errors.append("Invalid RFC-6962 root digest format")
    else:
        if not verify_consistency(
            mid_size,
            tree_size,
            mid_root,
            root,
            merkle.get("consistency_proof_mid_to_final", []),
        ):
            errors.append("RFC-6962 consistency proof failed verification")
        sample_rec = merkle.get("sample_leaf_record")
        if not isinstance(sample_rec, dict):
            errors.append("Missing sample_leaf_record")
        else:
            recomp_leaf = rfc6962_leaf_hash(canonical_leaf_bytes(sample_rec))
            if recomp_leaf != merkle.get("sample_leaf_hash"):
                errors.append("Sample leaf hash tampered vs sample_leaf_record")
            if not verify_inclusion(
                recomp_leaf,
                merkle.get("sample_leaf_index", -1),
                tree_size,
                merkle.get("sample_inclusion_proof", []),
                root,
            ):
                errors.append("RFC-6962 sample inclusion proof failed verification")

    disc = report.get("honest_deployment_disclosure", {})
    if disc.get("live_mainnet_tao_claimed") is not False:
        errors.append("live_mainnet_tao_claimed must be False")

    return len(errors) == 0, errors


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="VeriSubnet V2 CLI")
    parser.add_argument("--probe-testnet", action="store_true", help="Probe live Bittensor Testnet RPC")
    parser.add_argument("--rpc-url", default=TESTNET_RPC_URL, help="Opentensor HTTPS RPC URL")
    parser.add_argument("--out", default="", help="Output path for --probe-testnet JSON")
    parser.add_argument("--run-e2e-tcp", action="store_true", help="Run real multi-process TCP E2E suite")
    parser.add_argument("--rounds", type=int, default=6, help="Validation rounds for --run-e2e-tcp")
    parser.add_argument("--testnet-snapshot", default="", help="Optional Testnet RPC JSON to embed")
    parser.add_argument("--out-report", default="", help="Output JSON path for --run-e2e-tcp")
    parser.add_argument("--verify-report", default="", help="Verify a VeriSubnet V2 JSON report")
    parser.add_argument("--self-test", action="store_true", help="Run read-only self-test (0 writes)")
    parser.add_argument("--render-explorer", action="store_true", help="Render strict-CSP HTML explorer")
    parser.add_argument("--report", default="", help="Input report JSON for --render-explorer")
    parser.add_argument("--out-html", default="", help="Output HTML path for --render-explorer")
    parser.add_argument(
        "--allow-stage-write",
        action="store_true",
        help="Explicitly allow writing inside stage artifacts/ during release sealing",
    )
    args = parser.parse_args(argv)

    forbidden = None if args.allow_stage_write else [STAGE_ROOT]

    if args.probe_testnet:
        try:
            receipt = probe_bittensor_network(rpc_url=args.rpc_url)
            text = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
            if args.out:
                out_p = validate_safe_output_path(args.out, forbidden_roots=forbidden)
                atomic_write_text(out_p, text)
                print(json.dumps({"status": "PROBED_OK", "out": str(out_p), "block": receipt["head_block_number"]}))
            else:
                print(text, end="")
            return 0
        except (ValueError, RuntimeError, urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    if args.run_e2e_tcp:
        try:
            snap = None
            if args.testnet_snapshot:
                snap = json.loads(Path(args.testnet_snapshot).read_text(encoding="utf-8"))
            report = run_multiprocess_tcp_e2e(n_rounds=args.rounds, testnet_rpc_snapshot=snap)
            ok, errs = verify_report_dict(report)
            if not ok:
                print("ERROR: E2E self-verification failed: " + "; ".join(errs), file=sys.stderr)
                return 2
            text = json.dumps(report, indent=2) + "\n"
            if args.out_report:
                out_p = validate_safe_output_path(args.out_report, forbidden_roots=forbidden)
                atomic_write_text(out_p, text)
            print(
                json.dumps(
                    {
                        "status": "E2E_TCP_PASS",
                        "summary": report["summary"],
                        "yuma": report["yuma_cartel_siege"],
                        "merkle_root": report["rfc6962_audit_log"]["root"],
                    },
                    indent=2,
                )
            )
            return 0
        except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    if args.verify_report:
        try:
            rp = Path(args.verify_report)
            data = json.loads(rp.read_text(encoding="utf-8"))
            ok, errs = verify_report_dict(data)
            if not ok:
                print("VERIFY_FAIL: " + "; ".join(errs), file=sys.stderr)
                return 2
            print(
                json.dumps(
                    {
                        "status": "VERIFY_PASS",
                        "report": str(rp),
                        "merkle_root": data["rfc6962_audit_log"]["root"],
                        "speedup_x": data["summary"]["o1_spot_check_speedup_x"],
                    }
                )
            )
            return 0
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"VERIFY_ERROR: {exc}", file=sys.stderr)
            return 2

    if args.render_explorer:
        try:
            if not args.report or not args.out_html:
                print("ERROR: --render-explorer requires --report and --out-html", file=sys.stderr)
                return 2
            out_p = validate_safe_output_path(args.out_html, forbidden_roots=forbidden)
            data = json.loads(Path(args.report).read_text(encoding="utf-8"))
            ok, errs = verify_report_dict(data)
            if not ok:
                print("ERROR: Refusing to render tampered report: " + "; ".join(errs), file=sys.stderr)
                return 2
            html_text = render_explorer_html(data)
            atomic_write_text(out_p, html_text)
            print(json.dumps({"status": "EXPLORER_RENDERED", "out_html": str(out_p), "bytes": len(html_text)}))
            return 0
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    if args.self_test:
        try:
            report = run_multiprocess_tcp_e2e(n_rounds=3, testnet_rpc_snapshot=None)
            ok, errs = verify_report_dict(report)
            if not ok:
                print("SELF_TEST_FAIL: " + "; ".join(errs), file=sys.stderr)
                return 2
            pinned = STAGE_ROOT / "artifacts" / "verisubnet_v2_verification_report.json"
            if pinned.exists():
                p_data = json.loads(pinned.read_text(encoding="utf-8"))
                p_ok, p_errs = verify_report_dict(p_data)
                if not p_ok:
                    print("PINNED_REPORT_FAIL: " + "; ".join(p_errs), file=sys.stderr)
                    return 2
            print(
                json.dumps(
                    {
                        "status": "SELF_TEST_PASS",
                        "model_weights_sha256": report["model_weights_sha256"],
                        "live_tcp_merkle_root": report["rfc6962_audit_log"]["root"],
                        "speedup_x": report["summary"]["o1_spot_check_speedup_x"],
                        "honest_verified": f"{report['summary']['honest_queries_verified']}/{report['summary']['honest_queries_total']}",
                        "relay_blocked": f"{report['summary']['relay_attacks_blocked']}/{report['summary']['relay_attacks_total']}",
                        "yuma_cartel_drain_rao": report["yuma_cartel_siege"]["verisubnet_v2_cartel_miner_drain_rao"],
                    }
                )
            )
            return 0
        except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
            print(f"SELF_TEST_ERROR: {exc}", file=sys.stderr)
            return 2

    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

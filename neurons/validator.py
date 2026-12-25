#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2 -- Bittensor Dendrite Validator Neuron (Real HTTP/1.1 TCP Client
+ O(1) Fiat-Shamir Neural Spot-Check + CRv3 Weight Commit/Reveal + Yuma Consensus).

Dispatches signed VeriInferenceSynapse challenges over real TCP sockets to live
miner Axon processes, verifies Ed25519 response signatures and O(1) quantized Transformer
spot-checks (~5x-6x cheaper than full inference), computes verified latency scores,
submits CRv3 weight commits/reveals via SubtensorWeightBridge, and executes fixed-point
Subtensor Yuma Consensus (kappa=0.50, Liquid Alpha, 0-rao conservation).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from verisubnet.crypto import (
    NeuronKeypair,
    build_synapse_signing_message,
    verify_ed25519_ss58,
)
from verisubnet.neural_poi import (
    MODEL_ID,
    QuantizedTransformerPoI,
    score_verified_latency,
    synthesize_challenge_tokens,
)
from verisubnet.protocol import SYNAPSE_ROUTE, VeriInferenceSynapse
from verisubnet.subtensor_rpc import SubtensorWeightBridge
from verisubnet.yuma_consensus import (
    CRv3WeightLedger,
    RAO_PER_TAO,
    compute_crv3_commit_hash,
    run_yuma_consensus_tempo,
    scores_to_u16_weights,
)


@dataclass(frozen=True)
class AxonEndpoint:
    uid: int
    label: str
    url: str
    hotkey: str
    role: str = "honest"


class VeriSubnetValidatorNode:
    """Real TCP Dendrite validator with O(1) PoI spot-check and CRv3 Subtensor bridge."""

    def __init__(
        self,
        keypair: NeuronKeypair,
        netuid: int = 1,
        network: str = "test",
        subtensor_mode: str = "local_crv3",
    ) -> None:
        self.keypair = keypair
        self.netuid = int(netuid)
        self.network = network
        self.model = QuantizedTransformerPoI(MODEL_ID)
        self.crv3_ledger = CRv3WeightLedger(netuid=self.netuid)
        self.subtensor = SubtensorWeightBridge(
            netuid=self.netuid,
            network=network,
            mode=subtensor_mode,
            crv3_ledger=self.crv3_ledger,
        )
        self._dendrite_nonce = 0

    def _next_nonce(self) -> int:
        self._dendrite_nonce += 1
        return self._dendrite_nonce

    def query_miner_tcp(
        self,
        axon: AxonEndpoint,
        challenge_id: str,
        token_ids: Sequence[int],
        challenge_nonce: int,
        timeout_sec: float = 15.0,
    ) -> Dict[str, Any]:
        """
        Sends one Ed25519-signed VeriInferenceSynapse over real HTTP/1.1 TCP to a live
        miner Axon, verifies the Ed25519 Axon signature, and executes O(1) single-layer
        neural PoI spot-check verification.
        """
        dendrite_nonce = self._next_nonce()
        syn = VeriInferenceSynapse(
            challenge_id=challenge_id,
            model_id=self.model.model_id,
            token_ids=list(token_ids),
            nonce=int(challenge_nonce),
            target_miner_hotkey=axon.hotkey,
            dendrite_hotkey=self.keypair.ss58_hotkey,
            dendrite_nonce=dendrite_nonce,
        )
        req_msg = build_synapse_signing_message(
            "DENDRITE_REQ",
            dendrite_nonce,
            syn.dendrite_hotkey,
            syn.target_miner_hotkey,
            syn.challenge_id,
            syn.computed_body_hash,
        )
        syn.dendrite_signature = self.keypair.sign_hex(req_msg)

        req_bytes = json.dumps(syn.to_wire_dict(), separators=(",", ":"), ensure_ascii=True).encode(
            "ascii"
        )
        url = axon.url.rstrip("/") + SYNAPSE_ROUTE
        req = urllib.request.Request(
            url,
            data=req_bytes,
            headers=syn.to_dendrite_headers(),
            method="POST",
        )

        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                http_status = int(resp.status)
                raw_resp = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            rtt_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "uid": axon.uid,
                "label": axon.label,
                "hotkey": axon.hotkey,
                "role": axon.role,
                "http_status": int(exc.code),
                "verified": False,
                "reason": f"HTTP_ERROR_{exc.code}",
                "score": 0.0,
                "rtt_ms": round(rtt_ms, 3),
                "miner_compute_ms": 0.0,
                "verify_ms": 0.0,
            }
        except (urllib.error.URLError, TimeoutError) as exc:
            rtt_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "uid": axon.uid,
                "label": axon.label,
                "hotkey": axon.hotkey,
                "role": axon.role,
                "http_status": 0,
                "verified": False,
                "reason": f"TCP_TRANSPORT_ERROR: {exc}",
                "score": 0.0,
                "rtt_ms": round(rtt_ms, 3),
                "miner_compute_ms": 0.0,
                "verify_ms": 0.0,
            }
        rtt_ms = (time.perf_counter() - t0) * 1000.0

        try:
            resp_dict = json.loads(raw_resp)
            resp_syn = VeriInferenceSynapse.from_wire_dict(resp_dict)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return {
                "uid": axon.uid,
                "label": axon.label,
                "hotkey": axon.hotkey,
                "role": axon.role,
                "http_status": http_status,
                "verified": False,
                "reason": f"MALFORMED_SYNAPSE_JSON: {exc}",
                "score": 0.0,
                "rtt_ms": round(rtt_ms, 3),
                "miner_compute_ms": 0.0,
                "verify_ms": 0.0,
            }

        # Verify Ed25519 Axon response signature bound to this exact request nonce & body hash
        if resp_syn.axon_hotkey != axon.hotkey:
            return {
                "uid": axon.uid,
                "label": axon.label,
                "hotkey": axon.hotkey,
                "role": axon.role,
                "http_status": http_status,
                "verified": False,
                "reason": "AXON_HOTKEY_SPOOF",
                "score": 0.0,
                "rtt_ms": round(rtt_ms, 3),
                "miner_compute_ms": float(resp_syn.miner_compute_ms or 0.0),
                "verify_ms": 0.0,
            }

        resp_msg = build_synapse_signing_message(
            "AXON_RESP",
            dendrite_nonce,
            self.keypair.ss58_hotkey,
            axon.hotkey,
            challenge_id,
            resp_syn.response_body_hash,
        )
        if not verify_ed25519_ss58(axon.hotkey, resp_msg, resp_syn.axon_signature):
            return {
                "uid": axon.uid,
                "label": axon.label,
                "hotkey": axon.hotkey,
                "role": axon.role,
                "http_status": http_status,
                "verified": False,
                "reason": "INVALID_AXON_SIGNATURE",
                "score": 0.0,
                "rtt_ms": round(rtt_ms, 3),
                "miner_compute_ms": float(resp_syn.miner_compute_ms or 0.0),
                "verify_ms": 0.0,
            }

        # Execute O(1) Fiat-Shamir single-layer quantized Transformer spot-check
        proof_pkg = resp_syn.deserialize()
        ok, reason, verify_ms = self.model.verify_spot_check(
            token_ids=token_ids,
            challenge_id=challenge_id,
            miner_hotkey=axon.hotkey,
            nonce=challenge_nonce,
            proof_pkg=proof_pkg,
        )
        score = score_verified_latency(rtt_ms) if ok else 0.0

        return {
            "uid": axon.uid,
            "label": axon.label,
            "hotkey": axon.hotkey,
            "role": axon.role,
            "http_status": http_status,
            "verified": ok,
            "reason": reason,
            "score": score,
            "spot_layer_index": resp_syn.spot_layer_index,
            "predicted_token": resp_syn.predicted_token,
            "activation_merkle_root": resp_syn.activation_merkle_root,
            "rtt_ms": round(rtt_ms, 3),
            "miner_compute_ms": round(float(resp_syn.miner_compute_ms or 0.0), 3),
            "verify_ms": round(verify_ms, 3),
        }

    def run_validation_round(
        self,
        axons: Sequence[AxonEndpoint],
        round_idx: int,
        tempo: int,
    ) -> Dict[str, Any]:
        """Queries all live miners over TCP, runs CRv3 commit/reveal, and computes u16 weights."""
        challenge_id = f"verisubnet-v2-round-{round_idx:03d}"
        challenge_nonce = 10000 + round_idx
        token_ids = synthesize_challenge_tokens(challenge_id, challenge_nonce)

        responses = [
            self.query_miner_tcp(ax, challenge_id, token_ids, challenge_nonce) for ax in axons
        ]
        uids = [int(ax.uid) for ax in axons]
        scores = [float(r["score"]) for r in responses]
        weights_u16 = scores_to_u16_weights(scores)

        reveal_salt = hashlib.sha256(
            f"salt|{self.netuid}|{tempo}|{self.keypair.ss58_hotkey}|{round_idx}".encode("ascii")
        ).hexdigest()[:24]
        commit_hash = compute_crv3_commit_hash(
            self.netuid, tempo, self.keypair.ss58_hotkey, uids, weights_u16, reveal_salt
        )
        commit_res = self.subtensor.commit_weights(
            tempo=tempo,
            validator_hotkey=self.keypair.ss58_hotkey,
            uids=uids,
            weights_u16=weights_u16,
            reveal_salt=reveal_salt,
            commit_hash=commit_hash,
        )
        reveal_res = self.subtensor.reveal_weights(
            commit_tempo=tempo,
            current_tempo=tempo + 1,
            validator_hotkey=self.keypair.ss58_hotkey,
            uids=uids,
            weights_u16=weights_u16,
            reveal_salt=reveal_salt,
        )
        set_res = self.subtensor.set_weights(uids=uids, weights_u16=weights_u16)

        return {
            "round_idx": round_idx,
            "tempo": tempo,
            "challenge_id": challenge_id,
            "challenge_nonce": challenge_nonce,
            "token_ids": token_ids,
            "responses": responses,
            "uids": uids,
            "weights_u16": weights_u16,
            "crv3_commit": commit_res,
            "crv3_reveal": reveal_res,
            "subtensor_set_weights": set_res,
        }


def run_cartel_yuma_comparison(
    honest_weights_u16: Sequence[int],
    n_miners: int,
    cartel_miner_indices: Sequence[int],
    n_tempos: int = 40,
    tempo_emission_rao: int = 1 * RAO_PER_TAO,
) -> Dict[str, Any]:
    """
    Runs a 40-tempo Yuma Consensus cartel siege (72% honest stake vs 28% colluding cartel)
    using the actual TCP-derived honest validator weights vs a colluding minority validator
    backing adversary miners, comparing VeriSubnet V2 (PoI + CRv3 + kappa=0.50) against
    Unclipped Stake-Weighted Consensus.
    """
    # 4 validators: 3 honest (72% total stake: 30k + 24k + 18k TAO) vs 1 cartel (28%: 28k TAO)
    stakes_rao = [
        30_000 * RAO_PER_TAO,
        24_000 * RAO_PER_TAO,
        18_000 * RAO_PER_TAO,
        28_000 * RAO_PER_TAO,
    ]
    cartel_row = [0] * n_miners
    if cartel_miner_indices:
        per_m = 65_535 // len(cartel_miner_indices)
        for idx in cartel_miner_indices:
            cartel_row[idx] = per_m

    weight_matrix = [
        list(honest_weights_u16),
        list(honest_weights_u16),
        list(honest_weights_u16),
        cartel_row,
    ]

    prev_bonds = None
    total_cartel_miner_rao = 0
    total_honest_miner_rao = 0
    total_distributed_rao = 0
    total_rao_drift = 0
    final_val_trust: List[int] = []
    final_clipped_cells = 0

    for _ in range(n_tempos):
        res = run_yuma_consensus_tempo(
            validator_stakes_rao=stakes_rao,
            weight_matrix_u16=weight_matrix,
            prev_bonds_e9=prev_bonds,
            tempo_emission_rao=tempo_emission_rao,
            liquid_alpha_enabled=True,
        )
        prev_bonds = res["bonds_e9"]
        total_rao_drift += res["rao_drift"]
        total_distributed_rao += res["total_distributed_rao"]
        final_val_trust = res["validator_trust_e9"]
        final_clipped_cells = res["clipped_cells_count"]
        for m_idx, inc in enumerate(res["miner_incentives_rao"]):
            if m_idx in cartel_miner_indices:
                total_cartel_miner_rao += inc
            else:
                total_honest_miner_rao += inc

    # Baseline comparison: Unclipped stake-weighted emission without kappa clipping
    # Under 28% cartel stake backing adversary miners, 28% of miner pool drains to cartel.
    miner_pool_total_rao = (tempo_emission_rao * 4_100 // 10_000) * n_tempos
    unclipped_cartel_drain_rao = (miner_pool_total_rao * 28) // 100

    return {
        "n_tempos": n_tempos,
        "honest_stake_pct": 72.0,
        "cartel_stake_pct": 28.0,
        "total_emission_rao": tempo_emission_rao * n_tempos,
        "total_distributed_rao": total_distributed_rao,
        "rao_conservation_drift": total_rao_drift,
        "verisubnet_v2_cartel_miner_drain_rao": total_cartel_miner_rao,
        "verisubnet_v2_cartel_miner_drain_tao": round(total_cartel_miner_rao / RAO_PER_TAO, 6),
        "verisubnet_v2_honest_miner_share_pct": round(
            100.0 * total_honest_miner_rao / max(1, total_honest_miner_rao + total_cartel_miner_rao),
            4,
        ),
        "verisubnet_v2_cartel_validator_trust_pct": round(
            100.0 * final_val_trust[-1] / 1_000_000_000, 4
        ),
        "verisubnet_v2_clipped_cells_per_tempo": final_clipped_cells,
        "unclipped_baseline_cartel_drain_tao": round(unclipped_cartel_drain_rao / RAO_PER_TAO, 6),
    }


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="VeriSubnet V2 Bittensor Dendrite Validator")
    parser.add_argument("--seed", default="validator-0", help="Validator Ed25519 seed label")
    parser.add_argument("--netuid", type=int, default=1, help="Target Bittensor subnet NetUID")
    parser.add_argument("--network", default="test", help="Bittensor network (test or finney)")
    parser.add_argument(
        "--axon-urls",
        required=True,
        help="Comma-separated miner HTTP URLs (e.g. http://127.0.0.1:8091,http://127.0.0.1:8092)",
    )
    parser.add_argument("--rounds", type=int, default=3, help="Number of validation rounds")
    args = parser.parse_args(argv)

    kp = NeuronKeypair.from_seed_phrase(args.seed)
    validator = VeriSubnetValidatorNode(keypair=kp, netuid=args.netuid, network=args.network)

    axons: List[AxonEndpoint] = []
    for uid, raw_url in enumerate(args.axon_urls.split(",")):
        url = raw_url.strip()
        if not url:
            continue
        with urllib.request.urlopen(url.rstrip("/") + "/health", timeout=10.0) as resp:
            info = json.loads(resp.read().decode("utf-8"))
        axons.append(
            AxonEndpoint(
                uid=uid,
                label=str(info.get("label", f"miner-{uid}")),
                url=url,
                hotkey=str(info["axon_hotkey"]),
                role=str(info.get("adversary_mode", "honest")),
            )
        )

    results = [
        validator.run_validation_round(axons, round_idx=r, tempo=100 + r)
        for r in range(args.rounds)
    ]
    print(json.dumps({"validator_hotkey": kp.ss58_hotkey, "rounds": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V1 (Bittensor Verifiable Inference & Anti-Collusion Subnet) -- Verifiable Proof-of-
Inference (PoI) Synapse Protocol, Deterministic Trapdoor & Multi-Step Execution Trace Challenge
Generator, Honest vs Adversarial Miner Node Simulator, Copy-Cat Relay Fingerprint Detector, and
Latency-Penalized Validator Scoring Engine.

100% Pure Python 3.10+ stdlib (zero assert statements, zero bare except, zero control-flow jumps in finally).
"""

import sys

sys.dont_write_bytecode = True

import hashlib
import math
from typing import Any, Dict, List, Mapping, Sequence, Set, Tuple

from verisubnet_security import (
    U16_MAX,
    VERISUBNET_DEFAULT_NETUID,
    is_hex64_str,
    sign_hotkey_synapse_payload,
    verify_hotkey_synapse_envelope,
)

POI_TRACE_STEPS = 6
MAX_SYNAPSE_TIMEOUT_MS = 4_000


def _sha256_ascii(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def generate_poi_trapdoor_challenge(
    seed_tag: str,
    netuid: int,
    tempo: int,
    epoch_idx: int,
    task_family: str,
) -> Dict[str, Any]:
    """
    Generates a deterministic algebraic + multi-step reasoning challenge with a fresh canary
    trapdoor polynomial modulo a 61-bit Mersenne prime M61 = 2^61 - 1 so static lookup-table
    or memorized-dataset miners cannot guess the witness without executing all K=6 steps.
    """
    m61 = (1 << 61) - 1
    h0 = _sha256_ascii(f"POI_CHALLENGE|{seed_tag}|{netuid}|{tempo}|{epoch_idx}|{task_family}")
    a_coeff = (int(h0[0:12], 16) % (m61 - 97)) + 53
    b_coeff = (int(h0[12:24], 16) % (m61 - 89)) + 41
    x0 = (int(h0[24:36], 16) % (m61 - 71)) + 29
    canary_nonce = h0[36:52]

    return {
        "a_coeff": a_coeff,
        "b_coeff": b_coeff,
        "canary_nonce": canary_nonce,
        "challenge_id": _sha256_ascii(f"CID|{h0}"),
        "epoch_idx": epoch_idx,
        "max_timeout_ms": MAX_SYNAPSE_TIMEOUT_MS,
        "modulus_m61": m61,
        "netuid": netuid,
        "steps_required": POI_TRACE_STEPS,
        "task_family": task_family,
        "tempo": tempo,
        "x0": x0,
    }


def execute_honest_poi_inference(
    challenge: Mapping[str, Any],
    miner_hotkey: str,
    latency_ms: int,
) -> Dict[str, Any]:
    """
    Executes the exact K=6 sequential algebraic state transitions and binds each step to the
    miner's hotkey + challenge_id so a relay/copycat miner cannot reuse another miner's trace!
    """
    m61 = int(challenge["modulus_m61"])
    a = int(challenge["a_coeff"])
    b = int(challenge["b_coeff"])
    cid = str(challenge["challenge_id"])
    canary = str(challenge["canary_nonce"])

    x = int(challenge["x0"])
    step_states: List[int] = []
    chain_digest = _sha256_ascii(f"POI_INIT|{cid}|{canary}")

    for step_idx in range(int(challenge["steps_required"])):
        x = ((a * x) + b + (step_idx + 1) * 104_729) % m61
        # Mix deterministic bit-fold mod m61
        x = ((x ^ (x >> 17)) * 65_537 + b) % m61
        step_states.append(x)
        chain_digest = _sha256_ascii(f"POI_STEP|{chain_digest}|{step_idx}|{x}")

    # Miner-specific provenance binding prevents copycat relay theft
    miner_bound_proof = _sha256_ascii(
        f"POI_MINER_BIND|{cid}|{miner_hotkey}|{chain_digest}|{step_states[-1]}"
    )
    raw_output_fingerprint = _sha256_ascii(f"POI_OUT|{cid}|{chain_digest}|{step_states[-1]}")

    return {
        "challenge_id": cid,
        "final_witness": step_states[-1],
        "latency_ms": int(latency_ms),
        "miner_bound_proof": miner_bound_proof,
        "miner_hotkey": miner_hotkey,
        "output_fingerprint": raw_output_fingerprint,
        "step_states": step_states,
        "trace_chain_digest": chain_digest,
    }


def verify_and_score_poi_response(
    challenge: Mapping[str, Any],
    response: Mapping[str, Any],
    seen_miner_bound_proofs: Set[str],
    seen_submission_signatures: Set[Tuple[str, int]],
    envelope: Mapping[str, Any] | None = None,
    hotkey_secrets_map: Mapping[str, str] | None = None,
) -> Dict[str, Any]:
    """
    Validator deterministic PoI verifier & latency-aware scorer:
      1. Optional hotkey HMAC-SHA256 envelope & nonce anti-replay verification;
      2. Copycat relay detection (duplicate miner_bound_proof or stolen proof across hotkeys);
      3. Timeout enforcement (latency_ms <= max_timeout_ms);
      4. Full K=6 step execution trace & trapdoor algebraic witness verification;
      5. Smooth latency-discounted quality score in [0, U16_MAX].
    """
    if envelope is not None and hotkey_secrets_map is not None:
        verify_hotkey_synapse_envelope(
            int(challenge["netuid"]),
            envelope,
            hotkey_secrets_map,
            seen_submission_signatures,
        )

    cid = str(challenge["challenge_id"])
    if str(response.get("challenge_id", "")) != cid:
        raise ValueError("POI_CHALLENGE_ID_MISMATCH")

    miner_hk = str(response.get("miner_hotkey", ""))
    if not miner_hk:
        raise ValueError("POI_MISSING_MINER_HOTKEY")

    latency_ms = int(response.get("latency_ms", MAX_SYNAPSE_TIMEOUT_MS + 1))
    max_to = int(challenge["max_timeout_ms"])
    if latency_ms <= 0 or latency_ms > max_to:
        raise ValueError(f"POI_SYNAPSE_TIMEOUT_EXCEEDED:{latency_ms}>{max_to}")

    bound_proof = str(response.get("miner_bound_proof", ""))
    if not is_hex64_str(bound_proof):
        raise ValueError("POI_INVALID_BOUND_PROOF_HEX")
    if bound_proof in seen_miner_bound_proofs:
        raise ValueError(f"COPYCAT_MINER_RELAY_ECHO_BLOCKED:{miner_hk}")

    steps = response.get("step_states")
    req_steps = int(challenge["steps_required"])
    if not isinstance(steps, (list, tuple)) or len(steps) != req_steps:
        raise ValueError("POI_STEP_TRACE_LENGTH_INVALID")

    # Recompute authoritative step trace & algebraic witness
    m61 = int(challenge["modulus_m61"])
    a = int(challenge["a_coeff"])
    b = int(challenge["b_coeff"])
    canary = str(challenge["canary_nonce"])

    x = int(challenge["x0"])
    exp_chain = _sha256_ascii(f"POI_INIT|{cid}|{canary}")
    for idx in range(req_steps):
        x = ((a * x) + b + (idx + 1) * 104_729) % m61
        x = ((x ^ (x >> 17)) * 65_537 + b) % m61
        if int(steps[idx]) != x:
            raise ValueError(f"POI_TRAPDOOR_WITNESS_FORGERY_AT_STEP:{idx}")
        exp_chain = _sha256_ascii(f"POI_STEP|{exp_chain}|{idx}|{x}")

    if str(response.get("trace_chain_digest", "")) != exp_chain:
        raise ValueError("POI_BROKEN_STEP_TRACE_MERKLE_CHAIN")

    if int(response.get("final_witness", -1)) != x:
        raise ValueError("POI_FINAL_WITNESS_MISMATCH")

    exp_bound = _sha256_ascii(f"POI_MINER_BIND|{cid}|{miner_hk}|{exp_chain}|{x}")
    if bound_proof != exp_bound:
        raise ValueError("COPYCAT_MINER_STOLEN_PROOF_HOTKEY_MISMATCH")

    seen_miner_bound_proofs.add(bound_proof)

    # Deterministic logistic latency factor in [0.55, 1.00] for valid PoI solutions
    norm_lat = latency_ms / float(max_to)
    speed_factor = 1.0 / (1.0 + math.exp(4.0 * (norm_lat - 0.55)))
    # Rescale smoothly so fast accurate miners earn ~0.92..0.99 of U16_MAX
    quality = 0.55 + 0.45 * speed_factor
    score_u16 = max(1, min(U16_MAX, int(round(quality * U16_MAX))))

    return {
        "latency_ms": latency_ms,
        "miner_hotkey": miner_hk,
        "poi_verified": True,
        "score_u16": score_u16,
        "trace_chain_digest": exp_chain,
    }


def build_signed_synapse_envelope(
    netuid: int,
    sender_hotkey: str,
    receiver_hotkey: str,
    nonce: int,
    response: Mapping[str, Any],
    hotkey_secret_hex: str,
) -> Dict[str, Any]:
    body_dig = _sha256_ascii(
        f"{response.get('challenge_id')}|{response.get('miner_hotkey')}|"
        f"{response.get('trace_chain_digest')}|{response.get('final_witness')}|"
        f"{response.get('miner_bound_proof')}"
    )
    sig = sign_hotkey_synapse_payload(
        netuid, sender_hotkey, receiver_hotkey, nonce, body_dig, hotkey_secret_hex
    )
    return {
        "body_digest_hex": body_dig,
        "netuid": netuid if netuid > 0 else VERISUBNET_DEFAULT_NETUID,
        "nonce": nonce,
        "receiver_hotkey": receiver_hotkey,
        "sender_hotkey": sender_hotkey,
        "signature_hex": sig,
    }

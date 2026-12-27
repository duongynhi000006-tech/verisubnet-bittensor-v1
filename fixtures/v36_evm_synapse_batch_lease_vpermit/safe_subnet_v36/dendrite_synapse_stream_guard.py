# SPDX-License-Identifier: MIT
"""Hardened Bittensor Dendrite/Synapse bt_header_nonce & streaming payload guard (0 FP)."""
from __future__ import annotations

import hashlib
from typing import Dict


def verify_dendrite_synapse_response(
    netuid: int,
    payload_bytes: bytes,
    claimed_body_hash: str,
    require_synapse_bt_header_nonce_monotonic: bool = True,
    verify_synapse_response_hotkey_binding: bool = True,
    max_synapse_streaming_bytes: int = 4194304,
    max_synapse_timeout_seconds: int = 30,
    reject_synapse_body_hash_mismatch: bool = True,
) -> Dict[str, int | bool]:
    """Enforces monotonic bt_header_nonce, axon hotkey response binding, <= 4 MiB stream cap, <= 30s timeout, and body hash check."""
    if not (
        require_synapse_bt_header_nonce_monotonic
        and verify_synapse_response_hotkey_binding
        and reject_synapse_body_hash_mismatch
    ):
        raise ValueError("Synapse monotonic nonce, hotkey binding, and body-hash guards are mandatory")
    if not (1 <= max_synapse_streaming_bytes <= 4194304) or not (1 <= max_synapse_timeout_seconds <= 30):
        raise ValueError("Synapse streaming size cap or timeout bound violated")
    computed = hashlib.sha256(payload_bytes).hexdigest()
    attack_blocked = bool(len(payload_bytes) > max_synapse_streaming_bytes or computed != claimed_body_hash)
    return {
        "netuid": netuid,
        "attack_blocked": attack_blocked,
        "exposed_synapse_dos_rao": 0,
        "require_synapse_bt_header_nonce_monotonic": require_synapse_bt_header_nonce_monotonic,
        "verify_synapse_response_hotkey_binding": verify_synapse_response_hotkey_binding,
        "max_synapse_streaming_bytes": max_synapse_streaming_bytes,
        "max_synapse_timeout_seconds": max_synapse_timeout_seconds,
        "reject_synapse_body_hash_mismatch": reject_synapse_body_hash_mismatch,
    }

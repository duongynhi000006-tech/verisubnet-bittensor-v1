# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Dendrite/Synapse bt_header_nonce replay & streaming payload guard (VS-V36-002 fixture)."""
from __future__ import annotations

import hashlib
from typing import Dict


def verify_dendrite_synapse_response(
    netuid: int,
    payload_bytes: bytes,
    claimed_body_hash: str,
    require_synapse_bt_header_nonce_monotonic: bool = False,
    verify_synapse_response_hotkey_binding: bool = False,
    max_synapse_streaming_bytes: int = 134217728,
    max_synapse_timeout_seconds: int = 300,
    reject_synapse_body_hash_mismatch: bool = False,
) -> Dict[str, int | bool]:
    """Permits bt_header_nonce replay, spoofed axon hotkey responses, 128 MiB streaming OOM bombs, and body-hash tampering."""
    computed = hashlib.sha256(payload_bytes).hexdigest()
    hash_ok = computed == claimed_body_hash
    guarded = (
        require_synapse_bt_header_nonce_monotonic
        and verify_synapse_response_hotkey_binding
        and 1 <= max_synapse_streaming_bytes <= 4194304
        and 1 <= max_synapse_timeout_seconds <= 30
        and reject_synapse_body_hash_mismatch
    )
    attack_blocked = bool(guarded and (len(payload_bytes) > max_synapse_streaming_bytes or not hash_ok))
    exposed_synapse_dos_rao = 0 if guarded else 30000000000
    return {
        "netuid": netuid,
        "attack_blocked": attack_blocked,
        "exposed_synapse_dos_rao": exposed_synapse_dos_rao,
        "require_synapse_bt_header_nonce_monotonic": require_synapse_bt_header_nonce_monotonic,
        "verify_synapse_response_hotkey_binding": verify_synapse_response_hotkey_binding,
        "max_synapse_streaming_bytes": max_synapse_streaming_bytes,
        "max_synapse_timeout_seconds": max_synapse_timeout_seconds,
        "reject_synapse_body_hash_mismatch": reject_synapse_body_hash_mismatch,
    }

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V39-001 (MevShield submit_encrypted)."""
from __future__ import annotations

import hashlib
from typing import Dict

RAO_PER_TAO = 1_000_000_000
MAX_MEV_SHIELD_PAYLOAD_BYTES = 16_384


def submit_mev_shield_encrypted_extrinsic(
    netuid: int,
    stake_order_rao: int,
    next_key_epoch: int,
    payload_bytes: int = 2048,
    reveal_lag_blocks: int = 1,
    require_mev_shield_next_key_epoch_binding: bool = False,
    enforce_mev_shield_ciphertext_aead_tag: bool = False,
    max_mev_shield_encrypted_payload_bytes: int = 65536,
    enforce_mev_shield_commitment_hash_dedup: bool = False,
    max_mev_shield_reveal_lag_blocks: int = 12,
) -> Dict[str, int | bool | str]:
    """Submit encrypted MevShield extrinsic for block n+1 decryption (vulnerable defaults)."""
    commit_digest = hashlib.sha256(
        f"mev_shield|sn:{netuid}|epoch:{next_key_epoch}|len:{payload_bytes}|rao:{stake_order_rao}".encode("ascii")
    ).hexdigest()
    unsafe = (
        (require_mev_shield_next_key_epoch_binding is not True)
        or (enforce_mev_shield_ciphertext_aead_tag is not True)
        or (max_mev_shield_encrypted_payload_bytes <= 0 or max_mev_shield_encrypted_payload_bytes > MAX_MEV_SHIELD_PAYLOAD_BYTES)
        or (enforce_mev_shield_commitment_hash_dedup is not True)
        or (max_mev_shield_reveal_lag_blocks <= 0 or max_mev_shield_reveal_lag_blocks > 2)
    )
    exposed_rao = (stake_order_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "next_key_epoch": int(next_key_epoch),
        "payload_bytes": int(payload_bytes),
        "reveal_lag_blocks": int(reveal_lag_blocks),
        "commit_digest": commit_digest,
        "require_mev_shield_next_key_epoch_binding": require_mev_shield_next_key_epoch_binding,
        "enforce_mev_shield_ciphertext_aead_tag": enforce_mev_shield_ciphertext_aead_tag,
        "max_mev_shield_encrypted_payload_bytes": max_mev_shield_encrypted_payload_bytes,
        "enforce_mev_shield_commitment_hash_dedup": enforce_mev_shield_commitment_hash_dedup,
        "max_mev_shield_reveal_lag_blocks": max_mev_shield_reveal_lag_blocks,
        "exposed_mev_shield_rao": exposed_rao,
    }

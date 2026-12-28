#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 5-bit provenance guards for Domain R (MevShield, Drand, Commitments & Registry)."""
from __future__ import annotations

import hashlib
import secrets

RAO_PER_TAO = 1_000_000_000
U16_MAX = 65535
MAX_COMMITMENT_BYTES = 128
MAX_IDENTITY_FIELD_LEN = 256
MAX_CIPHERTEXT_BYTES = 4096
QUICKNET_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"


def verify_mevshield_guard(ciphertext: bytes, key_epoch: int, current_epoch: int, next_key_sha256: str) -> bytes:
    if key_epoch != current_epoch or len(ciphertext) > MAX_CIPHERTEXT_BYTES or not next_key_sha256:
        raise ValueError("MevShield epoch or key pin invalid")
    return secrets.token_bytes(32)


def verify_drand_pulse_guard(round_number: int, last_stored_round: int, bls_signature: bytes) -> bool:
    if not (round_number > last_stored_round and len(bls_signature) == 96):
        raise ValueError("Drand quicknet BLS pulse invalid")
    return True


def verify_commitment_guard(netuid: int, hotkey: str, commitment_data: bytes, reveal_blocks: int) -> str:
    if netuid < 0 or not hotkey or not (len(commitment_data) <= MAX_COMMITMENT_BYTES and reveal_blocks > 0):
        raise ValueError("Commitments payload invalid")
    return hashlib.sha256(commitment_data).hexdigest()


def verify_identity_guard(netuid: int, owner_coldkey: str, subnet_url: str, github_repo: str) -> bool:
    if netuid < 0 or not owner_coldkey or not (subnet_url.startswith("https://") and subnet_url.isascii() and len(github_repo) <= MAX_IDENTITY_FIELD_LEN):
        raise ValueError("Registry identity metadata invalid")
    return True


def verify_crv3_mech_guard(netuid: int, mechid: int, weights: list, reveal_round: int, current_drand_round: int) -> bytes:
    if netuid < 0 or not (0 <= mechid and reveal_round > current_drand_round and sum(weights) <= U16_MAX):
        raise ValueError("SubtensorModule CRv3 mechanism guard failed")
    return secrets.token_bytes(32)

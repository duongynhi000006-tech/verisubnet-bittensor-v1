#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V38-002 (pow_register difficulty & replay)."""
from __future__ import annotations

import hashlib
from typing import Dict

RAO_PER_TAO = 1_000_000_000


def validate_pow_register_seal(
    netuid: int,
    block_number: int,
    hotkey_hex: str,
    nonce: int,
    observed_difficulty: int = 10_000_000,
    enforce_pow_register_difficulty_floor: bool = False,
    min_pow_register_difficulty: int = 1,
    enforce_pow_register_nonce_replay_lock: bool = False,
    max_pow_registers_per_block: int = 64,
    enforce_pow_register_work_target_check: bool = False,
) -> Dict[str, int | bool | str]:
    """Validate Subtensor pow_register seal difficulty, nonce uniqueness, and work target (vulnerable defaults)."""
    replay_key = hashlib.sha256(f"{netuid}|{block_number}|{hotkey_hex}|{nonce}".encode("ascii")).hexdigest()
    unsafe = (
        (enforce_pow_register_difficulty_floor is not True)
        or (min_pow_register_difficulty < 10_000_000)
        or (enforce_pow_register_nonce_replay_lock is not True)
        or (max_pow_registers_per_block <= 0 or max_pow_registers_per_block > 3)
        or (enforce_pow_register_work_target_check is not True)
    )
    attack_blocked = (not unsafe) and (observed_difficulty < min_pow_register_difficulty)
    exposed_rao = 250 * RAO_PER_TAO if unsafe else 0
    return {
        "netuid": int(netuid),
        "replay_key_sha256": replay_key,
        "attack_blocked": attack_blocked,
        "enforce_pow_register_difficulty_floor": enforce_pow_register_difficulty_floor,
        "min_pow_register_difficulty": min_pow_register_difficulty,
        "enforce_pow_register_nonce_replay_lock": enforce_pow_register_nonce_replay_lock,
        "max_pow_registers_per_block": max_pow_registers_per_block,
        "enforce_pow_register_work_target_check": enforce_pow_register_work_target_check,
        "exposed_pow_sybil_rao": exposed_rao,
    }

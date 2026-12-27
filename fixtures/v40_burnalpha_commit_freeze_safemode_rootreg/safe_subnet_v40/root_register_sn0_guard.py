#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V40-005 (pallet_subtensor::root_register SN0)."""
from __future__ import annotations

from typing import Dict

MIN_ROOT_REGISTER_STAKE_FLOOR_RAO = 1_000_000_000_000
MIN_ROOT_REGISTER_COOLDOWN_BLOCKS = 360
MAX_ROOT_SLOTS_PER_COLDKEY = 1


def execute_root_register_sn0(
    netuid: int,
    challenger_stake_rao: int,
    require_root_register_coldkey_sig: bool = True,
    min_root_register_stake_floor_rao: int = 1000000000000,
    enforce_root_lowest_stake_eviction_order: bool = True,
    min_root_register_cooldown_blocks: int = 360,
    max_root_slots_per_coldkey: int = 1,
) -> Dict[str, int | bool]:
    """Execute SN0 root_register Top-64 validator slot admission (hardened defaults)."""
    unsafe = (
        (require_root_register_coldkey_sig is not True)
        or (min_root_register_stake_floor_rao < MIN_ROOT_REGISTER_STAKE_FLOOR_RAO)
        or (enforce_root_lowest_stake_eviction_order is not True)
        or (min_root_register_cooldown_blocks < MIN_ROOT_REGISTER_COOLDOWN_BLOCKS)
        or (max_root_slots_per_coldkey <= 0 or max_root_slots_per_coldkey > MAX_ROOT_SLOTS_PER_COLDKEY)
    )
    exposed_rao = (challenger_stake_rao * 2) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "challenger_stake_rao": int(challenger_stake_rao),
        "require_root_register_coldkey_sig": require_root_register_coldkey_sig,
        "min_root_register_stake_floor_rao": min_root_register_stake_floor_rao,
        "enforce_root_lowest_stake_eviction_order": enforce_root_lowest_stake_eviction_order,
        "min_root_register_cooldown_blocks": min_root_register_cooldown_blocks,
        "max_root_slots_per_coldkey": max_root_slots_per_coldkey,
        "exposed_root_register_rao": exposed_rao,
    }

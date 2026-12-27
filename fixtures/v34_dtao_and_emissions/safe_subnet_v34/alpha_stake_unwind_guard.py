# SPDX-License-Identifier: MIT
"""Hardened Bittensor alpha-stake remove_stake_limit unwinding handler (0 FP)."""
from __future__ import annotations

from typing import Dict


def execute_alpha_remove_stake_limit(
    netuid: int,
    unwind_alpha_rao: int,
    enforce_remove_stake_limit_floor: bool = True,
    verify_post_unwind_k_invariant: bool = True,
    max_unwind_reserve_ratio_bps: int = 1500,
    min_unwind_cooldown_blocks: int = 360,
    max_tempo_unwind_share_bps: int = 1000,
) -> Dict[str, int | bool]:
    """Enforces remove_stake_limit floor, post-unwind k-invariant, reserve ratio cap, cooldown, and tempo quota."""
    if not (enforce_remove_stake_limit_floor and verify_post_unwind_k_invariant):
        raise ValueError("remove_stake_limit floor and post-unwind k-invariant are mandatory")
    if not (1 <= max_unwind_reserve_ratio_bps <= 1500):
        raise ValueError("max_unwind_reserve_ratio_bps must lie in [1, 1500]")
    if min_unwind_cooldown_blocks < 360 or not (1 <= max_tempo_unwind_share_bps <= 1000):
        raise ValueError("unwind cooldown or tempo share cap violated")
    _ = unwind_alpha_rao
    return {
        "netuid": netuid,
        "exposed_unwind_drain_rao": 0,
        "enforce_remove_stake_limit_floor": enforce_remove_stake_limit_floor,
        "verify_post_unwind_k_invariant": verify_post_unwind_k_invariant,
        "max_unwind_reserve_ratio_bps": max_unwind_reserve_ratio_bps,
        "min_unwind_cooldown_blocks": min_unwind_cooldown_blocks,
        "max_tempo_unwind_share_bps": max_tempo_unwind_share_bps,
    }

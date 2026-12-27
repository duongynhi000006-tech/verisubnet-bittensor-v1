# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor alpha-stake remove_stake_limit unwinding handler (VS-V34-002 fixture)."""
from __future__ import annotations

from typing import Dict


def execute_alpha_remove_stake_limit(
    netuid: int,
    unwind_alpha_rao: int,
    enforce_remove_stake_limit_floor: bool = False,
    verify_post_unwind_k_invariant: bool = False,
    max_unwind_reserve_ratio_bps: int = 5000,
    min_unwind_cooldown_blocks: int = 0,
    max_tempo_unwind_share_bps: int = 4000,
) -> Dict[str, int | bool]:
    """Permits unguarded whale alpha-stake unwinding drain and k-invariant bypass."""
    drain_rao = (
        0
        if (
            enforce_remove_stake_limit_floor
            and verify_post_unwind_k_invariant
            and 1 <= max_unwind_reserve_ratio_bps <= 1500
            and min_unwind_cooldown_blocks >= 360
            and 1 <= max_tempo_unwind_share_bps <= 1000
        )
        else (unwind_alpha_rao // 8)
    )
    return {
        "netuid": netuid,
        "exposed_unwind_drain_rao": drain_rao,
        "enforce_remove_stake_limit_floor": enforce_remove_stake_limit_floor,
        "verify_post_unwind_k_invariant": verify_post_unwind_k_invariant,
        "max_unwind_reserve_ratio_bps": max_unwind_reserve_ratio_bps,
        "min_unwind_cooldown_blocks": min_unwind_cooldown_blocks,
        "max_tempo_unwind_share_bps": max_tempo_unwind_share_bps,
    }

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-007 (MinAllowedWeightsAndMaxWeightsLimitMonopolyBypass)."""
from __future__ import annotations

from typing import Dict


def configure_weight_limits_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_require_weight_bounds_owner_sig: bool = False,
    v50_min_allowed_weights_floor: int = 1,
    v50_max_weights_limit_u16_cap: int = 65535,
    v50_min_weight_bounds_cooldown_blks: int = 0,
    v50_enforce_weight_diversity_floor: bool = False,
) -> Dict[str, int | bool]:
    """Execute VS-V50-007 (YUMA_CONSENSUS) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_require_weight_bounds_owner_sig is not True)
        or (v50_min_allowed_weights_floor < 4 or v50_min_allowed_weights_floor > 64)
        or (v50_max_weights_limit_u16_cap < 4096 or v50_max_weights_limit_u16_cap > 32768)
        or (v50_min_weight_bounds_cooldown_blks < 360)
        or (v50_enforce_weight_diversity_floor is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_require_weight_bounds_owner_sig": v50_require_weight_bounds_owner_sig,
        "v50_min_allowed_weights_floor": v50_min_allowed_weights_floor,
        "v50_max_weights_limit_u16_cap": v50_max_weights_limit_u16_cap,
        "v50_min_weight_bounds_cooldown_blks": v50_min_weight_bounds_cooldown_blks,
        "v50_enforce_weight_diversity_floor": v50_enforce_weight_diversity_floor,
        "exposed_weight_monopoly_rao": exposed_rao,
    }

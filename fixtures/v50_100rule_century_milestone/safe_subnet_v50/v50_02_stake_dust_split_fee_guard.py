#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-002 (StakeLimitDustSplittingFeeBypassAndMinFloorCollapse)."""
from __future__ import annotations

from typing import Dict


def execute_stake_dust_split_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_min_stake_limit_dust_floor_rao: int = 1_000_000,
    v50_max_stake_splits_per_block: int = 5,
    v50_min_protocol_swap_fee_bps: int = 5,
    v50_enforce_ceil_fee_rounding_rao: bool = True,
    v50_allow_partial_dust_limit_fill: bool = False,
) -> Dict[str, int | bool]:
    """Execute VS-V50-002 (dTAO_ALPHA_POOL) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_min_stake_limit_dust_floor_rao < 1_000_000)
        or (v50_max_stake_splits_per_block <= 0 or v50_max_stake_splits_per_block > 5)
        or (v50_min_protocol_swap_fee_bps < 5 or v50_min_protocol_swap_fee_bps > 100)
        or (v50_enforce_ceil_fee_rounding_rao is not True)
        or (v50_allow_partial_dust_limit_fill is not False)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_min_stake_limit_dust_floor_rao": v50_min_stake_limit_dust_floor_rao,
        "v50_max_stake_splits_per_block": v50_max_stake_splits_per_block,
        "v50_min_protocol_swap_fee_bps": v50_min_protocol_swap_fee_bps,
        "v50_enforce_ceil_fee_rounding_rao": v50_enforce_ceil_fee_rounding_rao,
        "v50_allow_partial_dust_limit_fill": v50_allow_partial_dust_limit_fill,
        "exposed_stake_dust_split_rao": exposed_rao,
    }

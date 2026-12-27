#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-001 (AlphaPoolReserveRatioDesyncAndUncappedRecycleArbitrage)."""
from __future__ import annotations

from typing import Dict


def execute_alpha_recycle_ratio_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_require_recycle_alpha_origin_sig: bool = True,
    v50_max_alpha_overhang_ratio_bps: int = 15000,
    v50_max_single_recycle_shock_bps: int = 300,
    v50_min_post_recycle_pool_tao_rao: int = 500_000_000_000,
    v50_enforce_recycle_zero_rao_drift: bool = True,
) -> Dict[str, int | bool]:
    """Execute VS-V50-001 (dTAO_ALPHA_POOL) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_require_recycle_alpha_origin_sig is not True)
        or (v50_max_alpha_overhang_ratio_bps <= 0 or v50_max_alpha_overhang_ratio_bps > 15000)
        or (v50_max_single_recycle_shock_bps <= 0 or v50_max_single_recycle_shock_bps > 300)
        or (v50_min_post_recycle_pool_tao_rao < 500_000_000_000)
        or (v50_enforce_recycle_zero_rao_drift is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_require_recycle_alpha_origin_sig": v50_require_recycle_alpha_origin_sig,
        "v50_max_alpha_overhang_ratio_bps": v50_max_alpha_overhang_ratio_bps,
        "v50_max_single_recycle_shock_bps": v50_max_single_recycle_shock_bps,
        "v50_min_post_recycle_pool_tao_rao": v50_min_post_recycle_pool_tao_rao,
        "v50_enforce_recycle_zero_rao_drift": v50_enforce_recycle_zero_rao_drift,
        "exposed_alpha_recycle_ratio_rao": exposed_rao,
    }

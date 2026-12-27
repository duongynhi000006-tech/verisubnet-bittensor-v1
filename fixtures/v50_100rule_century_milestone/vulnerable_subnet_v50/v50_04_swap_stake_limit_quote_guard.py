#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-004 (SwapStakeLimitDualPoolStaleQuoteAndPartialFillSandwich)."""
from __future__ import annotations

from typing import Dict


def execute_swap_stake_limit_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_max_swap_limit_quote_age_blocks: int = 120,
    v50_allow_partial_swap_limit_fill: bool = True,
    v50_max_dual_pool_swap_slippage_bps: int = 3500,
    v50_min_swap_limit_output_rao: int = 0,
    v50_enforce_swap_limit_atomic_revert: bool = False,
) -> Dict[str, int | bool]:
    """Execute VS-V50-004 (dTAO_ALPHA_POOL) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_max_swap_limit_quote_age_blocks <= 0 or v50_max_swap_limit_quote_age_blocks > 3)
        or (v50_allow_partial_swap_limit_fill is not False)
        or (v50_max_dual_pool_swap_slippage_bps <= 0 or v50_max_dual_pool_swap_slippage_bps > 150)
        or (v50_min_swap_limit_output_rao < 100_000_000)
        or (v50_enforce_swap_limit_atomic_revert is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_max_swap_limit_quote_age_blocks": v50_max_swap_limit_quote_age_blocks,
        "v50_allow_partial_swap_limit_fill": v50_allow_partial_swap_limit_fill,
        "v50_max_dual_pool_swap_slippage_bps": v50_max_dual_pool_swap_slippage_bps,
        "v50_min_swap_limit_output_rao": v50_min_swap_limit_output_rao,
        "v50_enforce_swap_limit_atomic_revert": v50_enforce_swap_limit_atomic_revert,
        "exposed_swap_stake_limit_rao": exposed_rao,
    }

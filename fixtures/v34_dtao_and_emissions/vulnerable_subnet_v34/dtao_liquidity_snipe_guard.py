# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor dTAO add_stake_limit liquidity sniping handler (VS-V34-001 fixture)."""
from __future__ import annotations

from typing import Dict


def execute_dtao_add_stake_limit(
    netuid: int,
    stake_tao_rao: int,
    enforce_add_stake_limit_price: bool = False,
    max_snipe_slippage_bps: int = 1500,
    reject_partial_snipe_fill: bool = False,
    min_entry_commit_window_blocks: int = 0,
    min_pool_tao_depth_rao: int = 1000000000000,
) -> Dict[str, int | bool]:
    """Permits dTAO pool liquidity sniping and front-run sandwich extraction."""
    exposed_mev_rao = (
        0
        if (
            enforce_add_stake_limit_price
            and 1 <= max_snipe_slippage_bps <= 100
            and reject_partial_snipe_fill
            and min_entry_commit_window_blocks >= 2
            and min_pool_tao_depth_rao >= 20000000000000
        )
        else (stake_tao_rao // 10)
    )
    return {
        "netuid": netuid,
        "exposed_snipe_mev_rao": exposed_mev_rao,
        "enforce_add_stake_limit_price": enforce_add_stake_limit_price,
        "max_snipe_slippage_bps": max_snipe_slippage_bps,
        "reject_partial_snipe_fill": reject_partial_snipe_fill,
        "min_entry_commit_window_blocks": min_entry_commit_window_blocks,
        "min_pool_tao_depth_rao": min_pool_tao_depth_rao,
    }

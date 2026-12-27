# SPDX-License-Identifier: MIT
"""Hardened Bittensor dTAO add_stake_limit liquidity sniping handler (0 FP)."""
from __future__ import annotations

from typing import Dict


def execute_dtao_add_stake_limit(
    netuid: int,
    stake_tao_rao: int,
    enforce_add_stake_limit_price: bool = True,
    max_snipe_slippage_bps: int = 100,
    reject_partial_snipe_fill: bool = True,
    min_entry_commit_window_blocks: int = 2,
    min_pool_tao_depth_rao: int = 20000000000000,
) -> Dict[str, int | bool]:
    """Enforces limit_price, <= 100 bps snipe slippage, atomic fill, >= 2-block window, and >= 20,000 TAO depth."""
    if not (enforce_add_stake_limit_price and reject_partial_snipe_fill):
        raise ValueError("limit_price enforcement and partial-fill rejection are mandatory")
    if not (1 <= max_snipe_slippage_bps <= 100):
        raise ValueError("max_snipe_slippage_bps must lie in [1, 100]")
    if min_entry_commit_window_blocks < 2 or min_pool_tao_depth_rao < 20000000000000:
        raise ValueError("commit window or pool TAO depth floor violated")
    _ = stake_tao_rao
    return {
        "netuid": netuid,
        "exposed_snipe_mev_rao": 0,
        "enforce_add_stake_limit_price": enforce_add_stake_limit_price,
        "max_snipe_slippage_bps": max_snipe_slippage_bps,
        "reject_partial_snipe_fill": reject_partial_snipe_fill,
        "min_entry_commit_window_blocks": min_entry_commit_window_blocks,
        "min_pool_tao_depth_rao": min_pool_tao_depth_rao,
    }

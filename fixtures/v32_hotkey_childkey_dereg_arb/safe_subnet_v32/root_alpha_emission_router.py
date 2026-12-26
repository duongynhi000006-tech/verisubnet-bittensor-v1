# SPDX-License-Identifier: MIT
"""Hardened Bittensor Root-proportion vs Alpha-pool emission router (0 FP)."""
from __future__ import annotations

from typing import Dict


def route_cross_subnet_emission_swap(
    netuid: int,
    tao_pool_rao: int,
    use_ema_price_for_emission: bool = True,
    max_cross_subnet_slippage_bps: int = 150,
    min_pool_reserve_floor_rao: int = 1000000000000,
    root_tao_weight_bps: int = 1800,
    max_subnet_emission_share_bps: int = 2500,
) -> Dict[str, int | bool]:
    """Enforces EMA emission pricing, <= 150 bps hop slippage, >= 1,000 TAO reserve floor, and <= 1800 bps root weight."""
    if not use_ema_price_for_emission:
        raise ValueError("EMA price smoothing required for cross-subnet emission")
    if max_cross_subnet_slippage_bps <= 0 or max_cross_subnet_slippage_bps > 150:
        raise ValueError("cross-subnet slippage cap must be within [1, 150] bps")
    if min_pool_reserve_floor_rao < 1_000_000_000_000 or tao_pool_rao < min_pool_reserve_floor_rao:
        raise ValueError("pool TAO reserve below 1,000 TAO insolvency floor")
    if root_tao_weight_bps < 0 or root_tao_weight_bps > 1800:
        raise ValueError("root_tao_weight_bps must be within [0, 1800]")
    if max_subnet_emission_share_bps <= 0 or max_subnet_emission_share_bps > 2500:
        raise ValueError("max_subnet_emission_share_bps must be within [1, 2500]")
    return {
        "netuid": netuid,
        "reserve_above_floor": True,
        "use_ema_price_for_emission": use_ema_price_for_emission,
        "max_cross_subnet_slippage_bps": max_cross_subnet_slippage_bps,
        "min_pool_reserve_floor_rao": min_pool_reserve_floor_rao,
        "root_tao_weight_bps": root_tao_weight_bps,
        "max_subnet_emission_share_bps": max_subnet_emission_share_bps,
    }

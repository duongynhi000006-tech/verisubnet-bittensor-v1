# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Root-proportion vs Alpha-pool emission router (VS-V32-005 fixture)."""
from __future__ import annotations

from typing import Dict


def route_cross_subnet_emission_swap(
    netuid: int,
    tao_pool_rao: int,
    use_ema_price_for_emission: bool = False,
    max_cross_subnet_slippage_bps: int = 1200,
    min_pool_reserve_floor_rao: int = 0,
    root_tao_weight_bps: int = 5000,
    max_subnet_emission_share_bps: int = 6000,
) -> Dict[str, int | bool]:
    """Uses spot price for emission and allows deep pool-reserve drains and root weight skew."""
    return {
        "netuid": netuid,
        "reserve_above_floor": tao_pool_rao >= min_pool_reserve_floor_rao,
        "use_ema_price_for_emission": use_ema_price_for_emission,
        "max_cross_subnet_slippage_bps": max_cross_subnet_slippage_bps,
        "min_pool_reserve_floor_rao": min_pool_reserve_floor_rao,
        "root_tao_weight_bps": root_tao_weight_bps,
        "max_subnet_emission_share_bps": max_subnet_emission_share_bps,
    }

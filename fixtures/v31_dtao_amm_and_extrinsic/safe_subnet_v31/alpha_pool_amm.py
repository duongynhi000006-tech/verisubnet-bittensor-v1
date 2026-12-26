# SPDX-License-Identifier: MIT
"""Hardened Bittensor dTAO bidirectional alpha-pool swap router (0 FP)."""
from __future__ import annotations

from typing import Dict

BPS_DENOMINATOR = 10_000
MAX_PRICE_IMPACT_BPS = 150


def execute_dtao_alpha_pool_swap(
    netuid: int,
    direction: str,
    amount_in_rao: int,
    pool_tao_rao: int,
    pool_alpha_rao: int,
    min_out_rao: int = 1,
    max_price_impact_bps: int = 150,
    enforce_k_invariant: bool = True,
) -> Dict[str, int | str | bool]:
    """Enforces positive min_out_rao, <= 150 bps price impact, and x*y=k monotonicity."""
    if amount_in_rao <= 0 or pool_tao_rao <= 0 or pool_alpha_rao <= 0:
        raise ValueError("amount and reserves must be positive")
    if min_out_rao <= 0 or max_price_impact_bps <= 0 or max_price_impact_bps > MAX_PRICE_IMPACT_BPS or not enforce_k_invariant:
        raise ValueError("dTAO swap requires positive min_out_rao, <= 150 bps impact cap, and x*y=k check")
    k_before = pool_tao_rao * pool_alpha_rao
    if direction == "add_stake":
        spot_out = (pool_alpha_rao * amount_in_rao) // pool_tao_rao
        out_rao = (pool_alpha_rao * amount_in_rao) // (pool_tao_rao + amount_in_rao)
        k_after = (pool_tao_rao + amount_in_rao) * (pool_alpha_rao - out_rao)
    elif direction == "remove_stake":
        spot_out = (pool_tao_rao * amount_in_rao) // pool_alpha_rao
        out_rao = (pool_tao_rao * amount_in_rao) // (pool_alpha_rao + amount_in_rao)
        k_after = (pool_tao_rao - out_rao) * (pool_alpha_rao + amount_in_rao)
    else:
        raise ValueError("direction must be add_stake or remove_stake")
    if k_after < k_before:
        raise ValueError("x*y=k constant-product monotonicity violated")
    min_bound = (spot_out * (BPS_DENOMINATOR - max_price_impact_bps)) // BPS_DENOMINATOR
    if out_rao < min_out_rao or out_rao < min_bound:
        raise ValueError("dTAO slippage or price-impact bound exceeded")
    return {
        "netuid": netuid,
        "direction": direction,
        "amount_in_rao": amount_in_rao,
        "out_rao": out_rao,
        "min_out_rao": min_out_rao,
        "max_price_impact_bps": max_price_impact_bps,
        "enforce_k_invariant": enforce_k_invariant,
    }

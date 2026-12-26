# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor dTAO bidirectional alpha-pool swap router (VS-V31-001 fixture)."""
from __future__ import annotations

from typing import Dict


def execute_dtao_alpha_pool_swap(
    netuid: int,
    direction: str,
    amount_in_rao: int,
    pool_tao_rao: int,
    pool_alpha_rao: int,
    min_out_rao: int = 0,
    max_price_impact_bps: int = 10000,
    enforce_k_invariant: bool = False,
) -> Dict[str, int | str | bool]:
    """Executes add_stake / remove_stake without slippage floor, impact cap, or x*y=k check."""
    if amount_in_rao <= 0 or pool_tao_rao <= 0 or pool_alpha_rao <= 0:
        raise ValueError("amount and reserves must be positive")
    if direction == "add_stake":
        out_rao = (pool_alpha_rao * amount_in_rao) // (pool_tao_rao + amount_in_rao)
    elif direction == "remove_stake":
        out_rao = (pool_tao_rao * amount_in_rao) // (pool_alpha_rao + amount_in_rao)
    else:
        raise ValueError("direction must be add_stake or remove_stake")
    return {
        "netuid": netuid,
        "direction": direction,
        "amount_in_rao": amount_in_rao,
        "out_rao": out_rao,
        "min_out_rao": min_out_rao,
        "max_price_impact_bps": max_price_impact_bps,
        "enforce_k_invariant": enforce_k_invariant,
    }

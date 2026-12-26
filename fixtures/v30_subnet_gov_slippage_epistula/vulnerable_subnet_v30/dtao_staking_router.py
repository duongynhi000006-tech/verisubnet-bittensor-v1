# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor dTAO Alpha-to-TAO unstaking router (VS-SLIP-002 fixture)."""
from __future__ import annotations

from typing import Dict


def execute_dtao_unstake_alpha_to_tao(
    netuid: int,
    alpha_in_rao: int,
    pool_tao_rao: int,
    pool_alpha_rao: int,
    limit_price_rao: int = 0,
    max_slippage_bps: int = 10000,
    allow_partial: bool = True,
) -> Dict[str, int | bool]:
    """Executes dTAO Alpha-to-TAO unstake with zero slippage floor and partial fills enabled."""
    if alpha_in_rao <= 0 or pool_tao_rao <= 0 or pool_alpha_rao <= 0:
        raise ValueError("pool reserves and alpha amount must be positive")
    tao_out_rao = (pool_tao_rao * alpha_in_rao) // (pool_alpha_rao + alpha_in_rao)
    return {
        "netuid": netuid,
        "alpha_in_rao": alpha_in_rao,
        "tao_out_rao": tao_out_rao,
        "limit_price_rao": limit_price_rao,
        "max_slippage_bps": max_slippage_bps,
        "allow_partial": allow_partial,
    }

# SPDX-License-Identifier: MIT
"""Hardened Bittensor dTAO Alpha-to-TAO unstaking router (0 FP)."""
from __future__ import annotations

from typing import Dict

MAX_SLIPPAGE_BPS = 100
BPS_DENOMINATOR = 10_000


def execute_dtao_unstake_alpha_to_tao(
    netuid: int,
    alpha_in_rao: int,
    pool_tao_rao: int,
    pool_alpha_rao: int,
    limit_price_rao: int = 1,
    max_slippage_bps: int = 100,
    allow_partial: bool = False,
) -> Dict[str, int | bool]:
    """Enforces positive limit_price_rao, <=100 bps slippage cap, and atomic allow_partial=False."""
    if alpha_in_rao <= 0 or pool_tao_rao <= 0 or pool_alpha_rao <= 0:
        raise ValueError("pool reserves and alpha amount must be positive")
    if limit_price_rao <= 0 or max_slippage_bps > MAX_SLIPPAGE_BPS or allow_partial:
        raise ValueError("dTAO unstake requires positive limit_price_rao, <=100 bps slippage, and allow_partial=False")
    tao_out_rao = (pool_tao_rao * alpha_in_rao) // (pool_alpha_rao + alpha_in_rao)
    spot_out_rao = (pool_tao_rao * alpha_in_rao) // pool_alpha_rao
    min_acceptable_rao = (spot_out_rao * (BPS_DENOMINATOR - max_slippage_bps)) // BPS_DENOMINATOR
    if tao_out_rao < min_acceptable_rao:
        raise ValueError("dTAO slippage bound exceeded")
    return {
        "netuid": netuid,
        "alpha_in_rao": alpha_in_rao,
        "tao_out_rao": tao_out_rao,
        "limit_price_rao": limit_price_rao,
        "max_slippage_bps": max_slippage_bps,
        "allow_partial": allow_partial,
    }

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V39-002 (dTAO Concentrated Liquidity CLMM)."""
from __future__ import annotations

from typing import Dict

RAO_PER_TAO = 1_000_000_000
MIN_CLMM_LIQUIDITY_RAO = 100_000_000


def manage_dtao_clmm_position(
    netuid: int,
    tick_low: int,
    tick_high: int,
    tick_spacing: int,
    liquidity_delta_rao: int,
    enforce_clmm_strict_tick_low_lt_high: bool = True,
    enforce_clmm_tick_spacing_alignment: bool = True,
    reject_clmm_zero_liquidity_fee_claim: bool = True,
    min_clmm_position_liquidity_rao: int = 100000000,
    enforce_clmm_position_reserve_conservation: bool = True,
) -> Dict[str, int | bool]:
    """Execute dTAO add_liquidity / modify_position / remove_liquidity (hardened defaults)."""
    valid_ticks = (tick_low < tick_high) and (tick_spacing > 0) and (tick_low % tick_spacing == 0) and (tick_high % tick_spacing == 0)
    conservation_drift_rao = max(1, liquidity_delta_rao // 1000) if not enforce_clmm_position_reserve_conservation else 0
    unsafe = (
        (enforce_clmm_strict_tick_low_lt_high is not True)
        or (enforce_clmm_tick_spacing_alignment is not True)
        or (reject_clmm_zero_liquidity_fee_claim is not True)
        or (min_clmm_position_liquidity_rao < MIN_CLMM_LIQUIDITY_RAO)
        or (enforce_clmm_position_reserve_conservation is not True)
    )
    exposed_rao = (liquidity_delta_rao * 35) // 100 if unsafe else 0
    return {
        "netuid": int(netuid),
        "tick_low": int(tick_low),
        "tick_high": int(tick_high),
        "valid_ticks": valid_ticks,
        "conservation_drift_rao": conservation_drift_rao,
        "enforce_clmm_strict_tick_low_lt_high": enforce_clmm_strict_tick_low_lt_high,
        "enforce_clmm_tick_spacing_alignment": enforce_clmm_tick_spacing_alignment,
        "reject_clmm_zero_liquidity_fee_claim": reject_clmm_zero_liquidity_fee_claim,
        "min_clmm_position_liquidity_rao": min_clmm_position_liquidity_rao,
        "enforce_clmm_position_reserve_conservation": enforce_clmm_position_reserve_conservation,
        "exposed_clmm_position_rao": exposed_rao,
    }

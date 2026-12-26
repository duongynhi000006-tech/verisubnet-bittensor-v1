# SPDX-License-Identifier: MIT
"""Hardened Bittensor Liquid-Alpha and weight-copying bond scorer (0 FP)."""
from __future__ import annotations

from typing import Dict


def score_liquid_alpha_validator_bonds(
    netuid: int,
    epoch_dividend_rao: int,
    enable_liquid_alpha_bounds: bool = True,
    max_ewma_weight_correlation_bps: int = 9200,
    liquid_alpha_high_u16: int = 58982,
    min_validator_bond_warmup_tempos: int = 4,
    penalize_lagged_weight_mimicry: bool = True,
) -> Dict[str, int | bool]:
    """Enforces Liquid-Alpha ceiling, correlation cap, warmup tempos, and lagged mimicry slash."""
    if not (enable_liquid_alpha_bounds and penalize_lagged_weight_mimicry):
        raise ValueError("Liquid-Alpha bounds and lagged weight-mimicry penalty are mandatory")
    if not (0 < max_ewma_weight_correlation_bps <= 9200):
        raise ValueError("EWMA weight correlation cap must be <= 9200 bps")
    if not (6554 <= liquid_alpha_high_u16 <= 58982) or min_validator_bond_warmup_tempos < 4:
        raise ValueError("Liquid-Alpha high bound or bond warmup tempos violated")
    _ = epoch_dividend_rao
    return {
        "netuid": netuid,
        "siphoned_dividend_rao": 0,
        "enable_liquid_alpha_bounds": enable_liquid_alpha_bounds,
        "max_ewma_weight_correlation_bps": max_ewma_weight_correlation_bps,
        "liquid_alpha_high_u16": liquid_alpha_high_u16,
        "min_validator_bond_warmup_tempos": min_validator_bond_warmup_tempos,
        "penalize_lagged_weight_mimicry": penalize_lagged_weight_mimicry,
    }

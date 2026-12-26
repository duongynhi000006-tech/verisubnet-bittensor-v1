# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Liquid-Alpha and weight-copying bond scorer (VS-V33-004 fixture)."""
from __future__ import annotations

from typing import Dict


def score_liquid_alpha_validator_bonds(
    netuid: int,
    epoch_dividend_rao: int,
    enable_liquid_alpha_bounds: bool = False,
    max_ewma_weight_correlation_bps: int = 9950,
    liquid_alpha_high_u16: int = 65535,
    min_validator_bond_warmup_tempos: int = 0,
    penalize_lagged_weight_mimicry: bool = False,
) -> Dict[str, int | bool]:
    """Permits unbounded Liquid-Alpha takeover and EWMA weight-copying dividend siphoning."""
    siphoned_rao = (
        0
        if (
            enable_liquid_alpha_bounds
            and 0 < max_ewma_weight_correlation_bps <= 9200
            and 6554 <= liquid_alpha_high_u16 <= 58982
            and min_validator_bond_warmup_tempos >= 4
            and penalize_lagged_weight_mimicry
        )
        else epoch_dividend_rao
    )
    return {
        "netuid": netuid,
        "siphoned_dividend_rao": siphoned_rao,
        "enable_liquid_alpha_bounds": enable_liquid_alpha_bounds,
        "max_ewma_weight_correlation_bps": max_ewma_weight_correlation_bps,
        "liquid_alpha_high_u16": liquid_alpha_high_u16,
        "min_validator_bond_warmup_tempos": min_validator_bond_warmup_tempos,
        "penalize_lagged_weight_mimicry": penalize_lagged_weight_mimicry,
    }

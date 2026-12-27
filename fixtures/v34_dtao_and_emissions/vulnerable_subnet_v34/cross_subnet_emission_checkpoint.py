# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor cross-subnet root/alpha emission checkpoint handler (VS-V34-005 fixture)."""
from __future__ import annotations

from typing import Dict


def settle_cross_subnet_emission_checkpoint(
    netuid: int,
    block_emission_rao: int,
    use_ema_cross_subnet_emission_price: bool = False,
    max_tempo_checkpoint_age_blocks: int = 7200,
    max_root_emission_prop_bps: int = 5000,
    max_epoch_emission_delta_bps: int = 2500,
    enforce_zero_drift_checkpoint_rao: bool = False,
) -> Dict[str, int | bool]:
    """Permits spot-price emission skew, stale tempo checkpoints, and rao checkpoint drift."""
    root_rao = (block_emission_rao * 1800) // 10000
    alpha_rao = block_emission_rao - root_rao
    if enforce_zero_drift_checkpoint_rao:
        distributed_rao = root_rao + alpha_rao
        drift_rao = block_emission_rao - distributed_rao
    else:
        truncated_alpha = (alpha_rao // 1000) * 1000
        distributed_rao = root_rao + truncated_alpha
        drift_rao = block_emission_rao - distributed_rao
    return {
        "netuid": netuid,
        "distributed_rao": distributed_rao,
        "checkpoint_drift_rao": drift_rao,
        "use_ema_cross_subnet_emission_price": use_ema_cross_subnet_emission_price,
        "max_tempo_checkpoint_age_blocks": max_tempo_checkpoint_age_blocks,
        "max_root_emission_prop_bps": max_root_emission_prop_bps,
        "max_epoch_emission_delta_bps": max_epoch_emission_delta_bps,
        "enforce_zero_drift_checkpoint_rao": enforce_zero_drift_checkpoint_rao,
    }

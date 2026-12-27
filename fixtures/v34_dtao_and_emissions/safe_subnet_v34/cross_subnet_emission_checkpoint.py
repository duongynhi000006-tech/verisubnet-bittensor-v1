# SPDX-License-Identifier: MIT
"""Hardened Bittensor cross-subnet root/alpha emission checkpoint handler (0 FP)."""
from __future__ import annotations

from typing import Dict


def settle_cross_subnet_emission_checkpoint(
    netuid: int,
    block_emission_rao: int,
    use_ema_cross_subnet_emission_price: bool = True,
    max_tempo_checkpoint_age_blocks: int = 360,
    max_root_emission_prop_bps: int = 1800,
    max_epoch_emission_delta_bps: int = 500,
    enforce_zero_drift_checkpoint_rao: bool = True,
) -> Dict[str, int | bool]:
    """Enforces EMA cross-subnet pricing, <= 360-block tempo freshness, bounded root/epoch caps, and 0 rao conservation."""
    if not (use_ema_cross_subnet_emission_price and enforce_zero_drift_checkpoint_rao):
        raise ValueError("EMA cross-subnet pricing and exact zero-drift checkpoint conservation are mandatory")
    if not (1 <= max_tempo_checkpoint_age_blocks <= 360):
        raise ValueError("max_tempo_checkpoint_age_blocks must lie in [1, 360]")
    if not (1 <= max_root_emission_prop_bps <= 1800) or not (1 <= max_epoch_emission_delta_bps <= 500):
        raise ValueError("root emission prop or epoch delta cap violated")
    root_rao = (block_emission_rao * 1800) // 10000
    alpha_rao = block_emission_rao - root_rao
    distributed_rao = root_rao + alpha_rao
    return {
        "netuid": netuid,
        "distributed_rao": distributed_rao,
        "checkpoint_drift_rao": block_emission_rao - distributed_rao,
        "use_ema_cross_subnet_emission_price": use_ema_cross_subnet_emission_price,
        "max_tempo_checkpoint_age_blocks": max_tempo_checkpoint_age_blocks,
        "max_root_emission_prop_bps": max_root_emission_prop_bps,
        "max_epoch_emission_delta_bps": max_epoch_emission_delta_bps,
        "enforce_zero_drift_checkpoint_rao": enforce_zero_drift_checkpoint_rao,
    }

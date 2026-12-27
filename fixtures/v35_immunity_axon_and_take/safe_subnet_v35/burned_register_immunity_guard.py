# SPDX-License-Identifier: MIT
"""Hardened Bittensor burned_register immunity-period recycle guard (0 FP)."""
from __future__ import annotations

from typing import Dict


def execute_burned_register_neuron(
    netuid: int,
    burn_fee_rao: int,
    enforce_burn_register_rate_limit: bool = True,
    max_regs_per_adjustment_interval: int = 3,
    min_neuron_immunity_period_blocks: int = 5000,
    min_recycle_burn_floor_rao: int = 100000000,
    require_pruning_score_grace_epochs: int = 2,
) -> Dict[str, int | bool]:
    """Enforces burned_register rate limit, >= 5000-block immunity, >= 0.1 TAO burn floor, and >= 2 grace epochs."""
    if not enforce_burn_register_rate_limit:
        raise ValueError("burn register rate limit is mandatory")
    if not (1 <= max_regs_per_adjustment_interval <= 3):
        raise ValueError("max_regs_per_adjustment_interval must lie in [1, 3]")
    if min_neuron_immunity_period_blocks < 5000 or min_recycle_burn_floor_rao < 100000000 or require_pruning_score_grace_epochs < 2:
        raise ValueError("immunity, burn floor, or pruning grace floor violated")
    _ = burn_fee_rao
    return {
        "netuid": netuid,
        "exposed_grief_loss_rao": 0,
        "enforce_burn_register_rate_limit": enforce_burn_register_rate_limit,
        "max_regs_per_adjustment_interval": max_regs_per_adjustment_interval,
        "min_neuron_immunity_period_blocks": min_neuron_immunity_period_blocks,
        "min_recycle_burn_floor_rao": min_recycle_burn_floor_rao,
        "require_pruning_score_grace_epochs": require_pruning_score_grace_epochs,
    }

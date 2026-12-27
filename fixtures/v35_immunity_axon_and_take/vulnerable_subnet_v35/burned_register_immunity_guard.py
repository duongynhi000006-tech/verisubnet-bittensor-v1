# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor burned_register immunity-period recycle guard (VS-V35-001 fixture)."""
from __future__ import annotations

from typing import Dict


def execute_burned_register_neuron(
    netuid: int,
    burn_fee_rao: int,
    enforce_burn_register_rate_limit: bool = False,
    max_regs_per_adjustment_interval: int = 32,
    min_neuron_immunity_period_blocks: int = 100,
    min_recycle_burn_floor_rao: int = 1000,
    require_pruning_score_grace_epochs: int = 0,
) -> Dict[str, int | bool]:
    """Permits burned_register spam and immunity-period recycle griefing draining honest UIDs."""
    guarded = (
        enforce_burn_register_rate_limit
        and 1 <= max_regs_per_adjustment_interval <= 3
        and min_neuron_immunity_period_blocks >= 5000
        and min_recycle_burn_floor_rao >= 100000000
        and require_pruning_score_grace_epochs >= 2
    )
    exposed_grief_loss_rao = 0 if guarded else max(burn_fee_rao, 5000000000)
    return {
        "netuid": netuid,
        "exposed_grief_loss_rao": exposed_grief_loss_rao,
        "enforce_burn_register_rate_limit": enforce_burn_register_rate_limit,
        "max_regs_per_adjustment_interval": max_regs_per_adjustment_interval,
        "min_neuron_immunity_period_blocks": min_neuron_immunity_period_blocks,
        "min_recycle_burn_floor_rao": min_recycle_burn_floor_rao,
        "require_pruning_score_grace_epochs": require_pruning_score_grace_epochs,
    }

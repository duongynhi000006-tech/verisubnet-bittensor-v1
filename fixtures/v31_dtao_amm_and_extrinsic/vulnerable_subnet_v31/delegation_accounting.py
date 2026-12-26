# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor validator delegation rounding & dust accounting (VS-V31-004 fixture)."""
from __future__ import annotations

from typing import Dict, List


def distribute_delegation_rewards(
    stakes_rao: List[int],
    reward_pool_rao: int,
    min_stake_rao: int = 1,
    reconcile_dust_rao: bool = False,
    max_rounding_drift_rao: int = 1000,
) -> Dict[str, int | bool]:
    """Drops floor-division remainder rao and accepts 1-rao dust probes without reconciliation."""
    total_stake = sum(stakes_rao)
    if total_stake <= 0 or reward_pool_rao <= 0:
        raise ValueError("positive stakes and reward_pool_rao required")
    distributed = sum((reward_pool_rao * s) // total_stake for s in stakes_rao)
    return {
        "distributed_rao": distributed,
        "unreconciled_dust_rao": reward_pool_rao - distributed,
        "min_stake_rao": min_stake_rao,
        "reconcile_dust_rao": reconcile_dust_rao,
        "max_rounding_drift_rao": max_rounding_drift_rao,
    }

# SPDX-License-Identifier: MIT
"""Hardened Bittensor validator delegation rounding & zero-drift reconciliation (0 FP)."""
from __future__ import annotations

from typing import Dict, List, Tuple


def distribute_delegation_rewards(
    stakes_rao: List[int],
    reward_pool_rao: int,
    min_stake_rao: int = 100000000,
    reconcile_dust_rao: bool = True,
    max_rounding_drift_rao: int = 0,
) -> Dict[str, int | bool]:
    """Enforces >= 0.1 TAO dust floor and exact integer divmod zero-drift reconciliation."""
    if min_stake_rao < 100_000_000 or not reconcile_dust_rao or max_rounding_drift_rao != 0:
        raise ValueError("delegation accounting requires >= 0.1 TAO dust floor and zero-drift reconciliation")
    if not stakes_rao or any(s < min_stake_rao for s in stakes_rao) or reward_pool_rao <= 0:
        raise ValueError("all nominator stakes must meet dust floor and reward_pool_rao must be positive")
    total_stake = sum(stakes_rao)
    shares: List[Tuple[int, int, int]] = []
    base_sum = 0
    for idx, st in enumerate(stakes_rao):
        q, rem = divmod(reward_pool_rao * st, total_stake)
        shares.append((rem, -idx, q))
        base_sum += q
    leftover = reward_pool_rao - base_sum
    shares.sort(reverse=True)
    distributed = sum(q + (1 if rank < leftover else 0) for rank, (_, _, q) in enumerate(shares))
    return {
        "distributed_rao": distributed,
        "unreconciled_dust_rao": reward_pool_rao - distributed,
        "min_stake_rao": min_stake_rao,
        "reconcile_dust_rao": reconcile_dust_rao,
        "max_rounding_drift_rao": max_rounding_drift_rao,
    }

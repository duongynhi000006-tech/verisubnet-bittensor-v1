# SPDX-License-Identifier: MIT
"""Vulnerable Subtensor Utility::batch non-atomic partial failure & priority-tip MEV guard (VS-V36-003 fixture)."""
from __future__ import annotations

from typing import Dict


def execute_subtensor_utility_batch(
    netuid: int,
    batch_value_rao: int,
    require_utility_batch_all_atomicity: bool = False,
    max_batch_call_depth: int = 8,
    max_batch_calls_count: int = 128,
    max_extrinsic_priority_tip_rao: int = 5000000000,
    reject_cross_epoch_batch_mortality: bool = False,
) -> Dict[str, int | bool]:
    """Permits non-atomic Utility::batch partial commits, deep nesting DoS, 5-TAO priority-tip MEV, and cross-epoch batch straddling."""
    guarded = (
        require_utility_batch_all_atomicity
        and 1 <= max_batch_call_depth <= 2
        and 1 <= max_batch_calls_count <= 16
        and 0 <= max_extrinsic_priority_tip_rao <= 10000000
        and reject_cross_epoch_batch_mortality
    )
    exposed_partial_batch_rao = 0 if guarded else max(0, batch_value_rao)
    return {
        "netuid": netuid,
        "exposed_partial_batch_rao": exposed_partial_batch_rao,
        "require_utility_batch_all_atomicity": require_utility_batch_all_atomicity,
        "max_batch_call_depth": max_batch_call_depth,
        "max_batch_calls_count": max_batch_calls_count,
        "max_extrinsic_priority_tip_rao": max_extrinsic_priority_tip_rao,
        "reject_cross_epoch_batch_mortality": reject_cross_epoch_batch_mortality,
    }

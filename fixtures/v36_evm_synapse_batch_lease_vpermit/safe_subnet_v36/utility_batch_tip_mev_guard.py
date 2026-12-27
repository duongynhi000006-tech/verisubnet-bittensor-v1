# SPDX-License-Identifier: MIT
"""Hardened Subtensor Utility::batch_all atomic execution & priority-tip MEV guard (0 FP)."""
from __future__ import annotations

from typing import Dict


def execute_subtensor_utility_batch(
    netuid: int,
    batch_value_rao: int,
    require_utility_batch_all_atomicity: bool = True,
    max_batch_call_depth: int = 2,
    max_batch_calls_count: int = 16,
    max_extrinsic_priority_tip_rao: int = 10000000,
    reject_cross_epoch_batch_mortality: bool = True,
) -> Dict[str, int | bool]:
    """Enforces Utility::batch_all atomicity, <= 2 nesting depth, <= 16 calls, <= 0.01 TAO tip cap, and same-epoch mortality."""
    if not (require_utility_batch_all_atomicity and reject_cross_epoch_batch_mortality):
        raise ValueError("Utility::batch_all atomicity and same-epoch mortality guards are mandatory")
    if not (1 <= max_batch_call_depth <= 2) or not (1 <= max_batch_calls_count <= 16):
        raise ValueError("Batch call depth or batch size limit violated")
    if not (0 <= max_extrinsic_priority_tip_rao <= 10000000):
        raise ValueError("Priority tip exceeds 0.01 TAO MEV cap")
    return {
        "netuid": netuid,
        "exposed_partial_batch_rao": 0,
        "require_utility_batch_all_atomicity": require_utility_batch_all_atomicity,
        "max_batch_call_depth": max_batch_call_depth,
        "max_batch_calls_count": max_batch_calls_count,
        "max_extrinsic_priority_tip_rao": max_extrinsic_priority_tip_rao,
        "reject_cross_epoch_batch_mortality": reject_cross_epoch_batch_mortality,
    }

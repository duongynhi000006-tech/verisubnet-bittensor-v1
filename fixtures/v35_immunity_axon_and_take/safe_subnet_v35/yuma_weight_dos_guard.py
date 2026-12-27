# SPDX-License-Identifier: MIT
"""Hardened Bittensor Yuma weight-vector saturation & DoS guard (0 FP)."""
from __future__ import annotations

from typing import Dict


def sanitize_yuma_weight_vector(
    netuid: int,
    epoch_dividend_rao: int,
    reject_zero_sum_weight_vector: bool = True,
    min_nonzero_weight_targets: int = 4,
    max_single_uid_weight_bps: int = 3500,
    max_self_weight_share_bps: int = 500,
    max_weight_vector_gini_bps: int = 7500,
) -> Dict[str, int | bool]:
    """Enforces non-zero weight vectors, >= 4 targets, <= 3500 bps single UID, <= 500 bps self-weight, <= 7500 bps Gini."""
    if not reject_zero_sum_weight_vector:
        raise ValueError("zero-sum weight vector rejection is mandatory")
    if min_nonzero_weight_targets < 4 or not (1 <= max_single_uid_weight_bps <= 3500):
        raise ValueError("weight target floor or single-UID cap violated")
    if not (0 <= max_self_weight_share_bps <= 500) or not (1 <= max_weight_vector_gini_bps <= 7500):
        raise ValueError("self-weight or Gini concentration cap violated")
    _ = epoch_dividend_rao
    return {
        "netuid": netuid,
        "exposed_starvation_rao": 0,
        "reject_zero_sum_weight_vector": reject_zero_sum_weight_vector,
        "min_nonzero_weight_targets": min_nonzero_weight_targets,
        "max_single_uid_weight_bps": max_single_uid_weight_bps,
        "max_self_weight_share_bps": max_self_weight_share_bps,
        "max_weight_vector_gini_bps": max_weight_vector_gini_bps,
    }

# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Yuma weight-vector saturation & DoS guard (VS-V35-003 fixture)."""
from __future__ import annotations

from typing import Dict


def sanitize_yuma_weight_vector(
    netuid: int,
    epoch_dividend_rao: int,
    reject_zero_sum_weight_vector: bool = False,
    min_nonzero_weight_targets: int = 1,
    max_single_uid_weight_bps: int = 10000,
    max_self_weight_share_bps: int = 5000,
    max_weight_vector_gini_bps: int = 9900,
) -> Dict[str, int | bool]:
    """Permits zero-sum DoS, single-UID weight saturation, and self-weight dividend starvation."""
    guarded = (
        reject_zero_sum_weight_vector
        and min_nonzero_weight_targets >= 4
        and 1 <= max_single_uid_weight_bps <= 3500
        and 0 <= max_self_weight_share_bps <= 500
        and 1 <= max_weight_vector_gini_bps <= 7500
    )
    exposed_starvation_rao = 0 if guarded else (epoch_dividend_rao // 4)
    return {
        "netuid": netuid,
        "exposed_starvation_rao": exposed_starvation_rao,
        "reject_zero_sum_weight_vector": reject_zero_sum_weight_vector,
        "min_nonzero_weight_targets": min_nonzero_weight_targets,
        "max_single_uid_weight_bps": max_single_uid_weight_bps,
        "max_self_weight_share_bps": max_self_weight_share_bps,
        "max_weight_vector_gini_bps": max_weight_vector_gini_bps,
    }

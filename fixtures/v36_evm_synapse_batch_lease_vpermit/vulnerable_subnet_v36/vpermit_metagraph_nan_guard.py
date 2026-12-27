# SPDX-License-Identifier: MIT
"""Vulnerable Validator-Permit Top-64 tie-break & stale-metagraph NaN weight guard (VS-V36-005 fixture)."""
from __future__ import annotations

from typing import Dict


def normalize_vpermit_weights_u16(
    netuid: int,
    epoch_pool_rao: int,
    reject_non_finite_weight_values: bool = False,
    enforce_deterministic_vpermit_tie_break: bool = False,
    max_metagraph_sync_staleness_blocks: int = 1800,
    min_vpermit_alpha_stake_floor_rao: int = 1000000000,
    require_u16_max_weight_renormalization: bool = False,
) -> Dict[str, int | bool]:
    """Permits NaN/Inf weight poisoning, non-deterministic Top-64 vpermit ties, 1800-block stale metagraphs, and unnormalized u16 weights."""
    guarded = (
        reject_non_finite_weight_values
        and enforce_deterministic_vpermit_tie_break
        and 1 <= max_metagraph_sync_staleness_blocks <= 100
        and min_vpermit_alpha_stake_floor_rao >= 1000000000000
        and require_u16_max_weight_renormalization
    )
    normalized_sum_u16 = 65535 if guarded else 0
    vpermit_drift_rao = 0 if guarded else max(0, epoch_pool_rao)
    return {
        "netuid": netuid,
        "normalized_sum_u16": normalized_sum_u16,
        "vpermit_drift_rao": vpermit_drift_rao,
        "reject_non_finite_weight_values": reject_non_finite_weight_values,
        "enforce_deterministic_vpermit_tie_break": enforce_deterministic_vpermit_tie_break,
        "max_metagraph_sync_staleness_blocks": max_metagraph_sync_staleness_blocks,
        "min_vpermit_alpha_stake_floor_rao": min_vpermit_alpha_stake_floor_rao,
        "require_u16_max_weight_renormalization": require_u16_max_weight_renormalization,
    }

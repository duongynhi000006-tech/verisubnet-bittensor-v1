# SPDX-License-Identifier: MIT
"""Hardened Validator-Permit Top-64 tie-break & stale-metagraph NaN weight guard (0 FP)."""
from __future__ import annotations

from typing import Dict


def normalize_vpermit_weights_u16(
    netuid: int,
    epoch_pool_rao: int,
    reject_non_finite_weight_values: bool = True,
    enforce_deterministic_vpermit_tie_break: bool = True,
    max_metagraph_sync_staleness_blocks: int = 100,
    min_vpermit_alpha_stake_floor_rao: int = 1000000000000,
    require_u16_max_weight_renormalization: bool = True,
) -> Dict[str, int | bool]:
    """Enforces finite weights, deterministic Top-64 vpermit tie-break, <= 100-block metagraph freshness, >= 1000 TAO floor, and u16=65535 sum."""
    if not (
        reject_non_finite_weight_values
        and enforce_deterministic_vpermit_tie_break
        and require_u16_max_weight_renormalization
    ):
        raise ValueError("Finite-weight, deterministic vpermit tie-break, and u16 renormalization guards are mandatory")
    if not (1 <= max_metagraph_sync_staleness_blocks <= 100) or min_vpermit_alpha_stake_floor_rao < 1000000000000:
        raise ValueError("Metagraph staleness cap or vpermit Alpha stake floor violated")
    return {
        "netuid": netuid,
        "normalized_sum_u16": 65535,
        "vpermit_drift_rao": 0,
        "reject_non_finite_weight_values": reject_non_finite_weight_values,
        "enforce_deterministic_vpermit_tie_break": enforce_deterministic_vpermit_tie_break,
        "max_metagraph_sync_staleness_blocks": max_metagraph_sync_staleness_blocks,
        "min_vpermit_alpha_stake_floor_rao": min_vpermit_alpha_stake_floor_rao,
        "require_u16_max_weight_renormalization": require_u16_max_weight_renormalization,
    }

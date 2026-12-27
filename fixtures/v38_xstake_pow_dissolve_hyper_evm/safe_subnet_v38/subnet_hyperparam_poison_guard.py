#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V38-004 (weights_version_key / bonds_moving_avg / activity_cutoff)."""
from __future__ import annotations

from typing import Dict

RAO_PER_TAO = 1_000_000_000


def validate_subnet_hyperparam_update(
    netuid: int,
    epoch_emission_rao: int,
    proposed_bonds_moving_avg_u64: int = 900_000,
    enforce_weights_version_key_monotonic_guard: bool = True,
    min_bonds_moving_avg_u64: int = 500000,
    max_bonds_moving_avg_u64: int = 975000,
    min_activity_cutoff_blocks: int = 360,
    min_subnet_hyperparam_update_cooldown_blocks: int = 360,
) -> Dict[str, int | bool]:
    """Validate weights_version_key, bonds_moving_avg, and activity_cutoff bounds (hardened defaults)."""
    unsafe = (
        (enforce_weights_version_key_monotonic_guard is not True)
        or (min_bonds_moving_avg_u64 < 500_000 or min_bonds_moving_avg_u64 > 975_000)
        or (max_bonds_moving_avg_u64 < 500_000 or max_bonds_moving_avg_u64 > 975_000)
        or (min_bonds_moving_avg_u64 > max_bonds_moving_avg_u64)
        or (min_activity_cutoff_blocks < 360 or min_activity_cutoff_blocks > 50_000)
        or (min_subnet_hyperparam_update_cooldown_blocks < 360)
    )
    in_bounds = (not unsafe) and (min_bonds_moving_avg_u64 <= proposed_bonds_moving_avg_u64 <= max_bonds_moving_avg_u64)
    exposed_rao = (epoch_emission_rao // 2) if unsafe else 0
    return {
        "netuid": int(netuid),
        "bonds_moving_avg_in_bounds": in_bounds,
        "enforce_weights_version_key_monotonic_guard": enforce_weights_version_key_monotonic_guard,
        "min_bonds_moving_avg_u64": min_bonds_moving_avg_u64,
        "max_bonds_moving_avg_u64": max_bonds_moving_avg_u64,
        "min_activity_cutoff_blocks": min_activity_cutoff_blocks,
        "min_subnet_hyperparam_update_cooldown_blocks": min_subnet_hyperparam_update_cooldown_blocks,
        "exposed_hyperparam_poison_rao": exposed_rao,
    }

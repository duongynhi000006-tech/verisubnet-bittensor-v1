# SPDX-License-Identifier: MIT
"""Hardened neuron_pruning immunity-window and registration_burn cap race guard (VS-V37-003 safe fixture)."""
from __future__ import annotations

from typing import Dict


def execute_neuron_pruning_and_reg_burn(
    netuid: int,
    burn_fee_rao: int,
    immune_uid_count: int = 8,
    enforce_neuron_pruning_immunity_shield: bool = True,
    enforce_registration_burn_cap_bounds: bool = True,
    min_registration_burn_floor_rao: int = 100000000,
    max_registration_burn_ceiling_rao: int = 100000000000,
    max_neuron_pruning_evictions_per_block: int = 2,
) -> Dict[str, int | bool]:
    """Enforces immune-UID pruning shield, [0.1..100 TAO] registration_burn bounds, and <= 2 evictions per block."""
    guarded = (
        enforce_neuron_pruning_immunity_shield
        and enforce_registration_burn_cap_bounds
        and min_registration_burn_floor_rao >= 100_000_000
        and 100_000_000 <= max_registration_burn_ceiling_rao <= 100_000_000_000
        and min_registration_burn_floor_rao <= max_registration_burn_ceiling_rao
        and 1 <= max_neuron_pruning_evictions_per_block <= 2
    )
    evicted_immune_uids = 0 if guarded else max(1, immune_uid_count // 2)
    exposed_pruning_grief_rao = 0 if guarded else max(0, burn_fee_rao)
    return {
        "netuid": netuid,
        "evicted_immune_uids": evicted_immune_uids,
        "exposed_pruning_grief_rao": exposed_pruning_grief_rao,
        "enforce_neuron_pruning_immunity_shield": enforce_neuron_pruning_immunity_shield,
        "enforce_registration_burn_cap_bounds": enforce_registration_burn_cap_bounds,
        "min_registration_burn_floor_rao": min_registration_burn_floor_rao,
        "max_registration_burn_ceiling_rao": max_registration_burn_ceiling_rao,
        "max_neuron_pruning_evictions_per_block": max_neuron_pruning_evictions_per_block,
    }

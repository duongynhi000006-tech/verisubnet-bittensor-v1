# SPDX-License-Identifier: MIT
"""Vulnerable neuron_pruning immunity-window and registration_burn cap race guard (VS-V37-003 fixture)."""
from __future__ import annotations

from typing import Dict


def execute_neuron_pruning_and_reg_burn(
    netuid: int,
    burn_fee_rao: int,
    immune_uid_count: int = 8,
    enforce_neuron_pruning_immunity_shield: bool = False,
    enforce_registration_burn_cap_bounds: bool = False,
    min_registration_burn_floor_rao: int = 1000,
    max_registration_burn_ceiling_rao: int = 5000000000000,
    max_neuron_pruning_evictions_per_block: int = 32,
) -> Dict[str, int | bool]:
    """Permits immune neuron pruning eviction races, uncapped registration_burn spikes/collapses, and single-block eviction bursts."""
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

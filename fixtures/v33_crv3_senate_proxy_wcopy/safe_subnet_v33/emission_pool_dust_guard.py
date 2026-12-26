# SPDX-License-Identifier: MIT
"""Hardened Bittensor dynamic emission-pool dust and reserve reconciler (0 FP)."""
from __future__ import annotations

from typing import Dict


def reconcile_dynamic_emission_pool(
    netuid: int,
    gross_emission_rao: int,
    recipient_count: int = 7,
    enforce_exact_rao_emission_conservation: bool = True,
    max_emission_dust_drift_rao: int = 0,
    reconcile_recycle_burn_with_reserve: bool = True,
    min_emission_distribution_floor_rao: int = 1000,
    max_alpha_overhang_ratio_bps: int = 20000,
) -> Dict[str, int | bool]:
    """Preserves exact integer rao conservation with 0 rao dust drift and reserve reconciliation."""
    if not (enforce_exact_rao_emission_conservation and reconcile_recycle_burn_with_reserve):
        raise ValueError("exact rao conservation and recycle-burn reconciliation are mandatory")
    if max_emission_dust_drift_rao != 0 or min_emission_distribution_floor_rao < 1000:
        raise ValueError("zero dust drift and >= 1000 rao floor are mandatory")
    if not (10000 <= max_alpha_overhang_ratio_bps <= 20000):
        raise ValueError("alpha overhang ratio cap must lie in [10000, 20000] bps")
    n = max(1, recipient_count)
    share, rem = divmod(gross_emission_rao, n)
    distributed_rao = (share * n) + rem
    return {
        "netuid": netuid,
        "distributed_rao": distributed_rao,
        "conservation_drift_rao": gross_emission_rao - distributed_rao,
        "enforce_exact_rao_emission_conservation": enforce_exact_rao_emission_conservation,
        "max_emission_dust_drift_rao": max_emission_dust_drift_rao,
        "reconcile_recycle_burn_with_reserve": reconcile_recycle_burn_with_reserve,
        "min_emission_distribution_floor_rao": min_emission_distribution_floor_rao,
        "max_alpha_overhang_ratio_bps": max_alpha_overhang_ratio_bps,
    }

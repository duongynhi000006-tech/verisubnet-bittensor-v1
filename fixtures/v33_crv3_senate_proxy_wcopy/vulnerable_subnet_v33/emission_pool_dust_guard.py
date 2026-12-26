# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor dynamic emission-pool dust and reserve reconciler (VS-V33-005 fixture)."""
from __future__ import annotations

from typing import Dict


def reconcile_dynamic_emission_pool(
    netuid: int,
    gross_emission_rao: int,
    recipient_count: int = 7,
    enforce_exact_rao_emission_conservation: bool = False,
    max_emission_dust_drift_rao: int = 50000,
    reconcile_recycle_burn_with_reserve: bool = False,
    min_emission_distribution_floor_rao: int = 0,
    max_alpha_overhang_ratio_bps: int = 50000,
) -> Dict[str, int | bool]:
    """Drops integer remainder dust and skips recycle-burn vs alpha-reserve reconciliation."""
    n = max(1, recipient_count)
    share, rem = divmod(gross_emission_rao, n)
    drift_rao = 0 if enforce_exact_rao_emission_conservation else rem
    distributed_rao = (share * n) + (rem if enforce_exact_rao_emission_conservation else 0)
    return {
        "netuid": netuid,
        "distributed_rao": distributed_rao,
        "conservation_drift_rao": drift_rao,
        "enforce_exact_rao_emission_conservation": enforce_exact_rao_emission_conservation,
        "max_emission_dust_drift_rao": max_emission_dust_drift_rao,
        "reconcile_recycle_burn_with_reserve": reconcile_recycle_burn_with_reserve,
        "min_emission_distribution_floor_rao": min_emission_distribution_floor_rao,
        "max_alpha_overhang_ratio_bps": max_alpha_overhang_ratio_bps,
    }

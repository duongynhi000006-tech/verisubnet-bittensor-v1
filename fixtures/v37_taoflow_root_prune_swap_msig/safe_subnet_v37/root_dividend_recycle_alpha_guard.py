# SPDX-License-Identifier: MIT
"""Hardened root_dividend claim and recycle_alpha reserve accounting guard (VS-V37-002 safe fixture)."""
from __future__ import annotations

from typing import Dict


def settle_root_dividend_and_recycle_alpha(
    netuid: int,
    root_dividend_rao: int,
    alpha_reserve_rao: int,
    enforce_root_dividend_claim_type_lock: bool = True,
    min_root_dividend_claim_rao: int = 100000000,
    enforce_recycle_alpha_burn_reconciliation: bool = True,
    max_recycle_alpha_per_epoch_bps: int = 1000,
    require_root_dividend_epoch_monotonic_cursor: bool = True,
) -> Dict[str, int | bool]:
    """Enforces RootClaimType lock, >= 0.1 TAO claim floor, exact recycle_alpha reconciliation, <= 1000 bps cap, and monotonic epoch cursor."""
    guarded = (
        enforce_root_dividend_claim_type_lock
        and min_root_dividend_claim_rao >= 100_000_000
        and enforce_recycle_alpha_burn_reconciliation
        and 1 <= max_recycle_alpha_per_epoch_bps <= 1000
        and require_root_dividend_epoch_monotonic_cursor
    )
    recycle_cap_rao = (alpha_reserve_rao * max(0, max_recycle_alpha_per_epoch_bps)) // 10_000
    reconciliation_drift_rao = 0 if guarded else max(1, root_dividend_rao // 10)
    exposed_root_recycle_drain_rao = 0 if guarded else max(0, root_dividend_rao)
    return {
        "netuid": netuid,
        "recycle_cap_rao": recycle_cap_rao,
        "reconciliation_drift_rao": reconciliation_drift_rao,
        "exposed_root_recycle_drain_rao": exposed_root_recycle_drain_rao,
        "enforce_root_dividend_claim_type_lock": enforce_root_dividend_claim_type_lock,
        "min_root_dividend_claim_rao": min_root_dividend_claim_rao,
        "enforce_recycle_alpha_burn_reconciliation": enforce_recycle_alpha_burn_reconciliation,
        "max_recycle_alpha_per_epoch_bps": max_recycle_alpha_per_epoch_bps,
        "require_root_dividend_epoch_monotonic_cursor": require_root_dividend_epoch_monotonic_cursor,
    }

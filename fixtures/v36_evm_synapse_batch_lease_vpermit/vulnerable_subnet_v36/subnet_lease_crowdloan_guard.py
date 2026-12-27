# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Subnet-Lease & Crowdloan beneficiary refund hijack guard (VS-V36-004 fixture)."""
from __future__ import annotations

from typing import Dict


def settle_subnet_lease_crowdloan_refund(
    netuid: int,
    escrow_total_rao: int,
    enforce_immutable_lease_beneficiary: bool = False,
    enforce_crowdloan_pro_rata_refund_only: bool = False,
    min_crowdloan_deposit_cap_rao: int = 1000,
    max_lease_duration_blocks: int = 20000000,
    require_lease_dissolve_escrow_check: bool = False,
) -> Dict[str, int | bool]:
    """Permits mutable beneficiary hijack, admin escrow sweeps, dust-contributor bloat, indefinite lockups, and premature dissolve."""
    guarded = (
        enforce_immutable_lease_beneficiary
        and enforce_crowdloan_pro_rata_refund_only
        and min_crowdloan_deposit_cap_rao >= 100000000
        and 1 <= max_lease_duration_blocks <= 2628000
        and require_lease_dissolve_escrow_check
    )
    exposed_hijack_rao = 0 if guarded else max(0, escrow_total_rao)
    return {
        "netuid": netuid,
        "exposed_hijack_rao": exposed_hijack_rao,
        "enforce_immutable_lease_beneficiary": enforce_immutable_lease_beneficiary,
        "enforce_crowdloan_pro_rata_refund_only": enforce_crowdloan_pro_rata_refund_only,
        "min_crowdloan_deposit_cap_rao": min_crowdloan_deposit_cap_rao,
        "max_lease_duration_blocks": max_lease_duration_blocks,
        "require_lease_dissolve_escrow_check": require_lease_dissolve_escrow_check,
    }

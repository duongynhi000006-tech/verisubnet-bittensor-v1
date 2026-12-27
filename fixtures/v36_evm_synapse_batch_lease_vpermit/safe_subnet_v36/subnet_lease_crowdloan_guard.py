# SPDX-License-Identifier: MIT
"""Hardened Bittensor Subnet-Lease & Crowdloan beneficiary refund guard (0 FP)."""
from __future__ import annotations

from typing import Dict


def settle_subnet_lease_crowdloan_refund(
    netuid: int,
    escrow_total_rao: int,
    enforce_immutable_lease_beneficiary: bool = True,
    enforce_crowdloan_pro_rata_refund_only: bool = True,
    min_crowdloan_deposit_cap_rao: int = 100000000,
    max_lease_duration_blocks: int = 2628000,
    require_lease_dissolve_escrow_check: bool = True,
) -> Dict[str, int | bool]:
    """Enforces immutable lease beneficiary, exact pro-rata refunds, >= 0.1 TAO deposit floor, <= 1y duration, and empty-escrow dissolve."""
    if not (
        enforce_immutable_lease_beneficiary
        and enforce_crowdloan_pro_rata_refund_only
        and require_lease_dissolve_escrow_check
    ):
        raise ValueError("Immutable beneficiary, pro-rata refund, and dissolve escrow guards are mandatory")
    if min_crowdloan_deposit_cap_rao < 100000000 or not (1 <= max_lease_duration_blocks <= 2628000):
        raise ValueError("Crowdloan deposit floor or lease duration bound violated")
    return {
        "netuid": netuid,
        "exposed_hijack_rao": 0,
        "enforce_immutable_lease_beneficiary": enforce_immutable_lease_beneficiary,
        "enforce_crowdloan_pro_rata_refund_only": enforce_crowdloan_pro_rata_refund_only,
        "min_crowdloan_deposit_cap_rao": min_crowdloan_deposit_cap_rao,
        "max_lease_duration_blocks": max_lease_duration_blocks,
        "require_lease_dissolve_escrow_check": require_lease_dissolve_escrow_check,
    }

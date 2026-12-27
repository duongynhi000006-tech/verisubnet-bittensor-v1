#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V38-003 (dissolve_network & set_subnet_locked)."""
from __future__ import annotations

from typing import Dict

RAO_PER_TAO = 1_000_000_000


def settle_dissolve_network_and_subnet_locked(
    netuid: int,
    pool_tao_rao: int,
    lock_deposit_rao: int = 100 * RAO_PER_TAO,
    require_dissolve_network_owner_coldkey_sig: bool = True,
    min_dissolve_network_timelock_blocks: int = 7200,
    enforce_set_subnet_locked_deposit_floor: bool = True,
    min_subnet_locked_deposit_rao: int = 100000000000,
    enforce_dissolve_pool_refund_conservation: bool = True,
) -> Dict[str, int | bool]:
    """Settle dissolve_network timelock, set_subnet_locked deposit floor, and pool refunds (hardened defaults)."""
    shares = (3, 5, 7)
    total_s = sum(shares)
    refunds = [(pool_tao_rao * s) // total_s for s in shares]
    rem = pool_tao_rao - sum(refunds)
    if enforce_dissolve_pool_refund_conservation:
        refunds[2] += rem
        refund_drift_rao = pool_tao_rao - sum(refunds)
    else:
        refund_drift_rao = max(1, rem)

    unsafe = (
        (require_dissolve_network_owner_coldkey_sig is not True)
        or (min_dissolve_network_timelock_blocks < 7200)
        or (enforce_set_subnet_locked_deposit_floor is not True)
        or (min_subnet_locked_deposit_rao < 100_000_000_000)
        or (enforce_dissolve_pool_refund_conservation is not True)
    )
    exposed_rao = (pool_tao_rao // 4) if unsafe else 0
    return {
        "netuid": int(netuid),
        "lock_deposit_rao": int(lock_deposit_rao),
        "refund_sum_rao": sum(refunds),
        "refund_drift_rao": refund_drift_rao,
        "require_dissolve_network_owner_coldkey_sig": require_dissolve_network_owner_coldkey_sig,
        "min_dissolve_network_timelock_blocks": min_dissolve_network_timelock_blocks,
        "enforce_set_subnet_locked_deposit_floor": enforce_set_subnet_locked_deposit_floor,
        "min_subnet_locked_deposit_rao": min_subnet_locked_deposit_rao,
        "enforce_dissolve_pool_refund_conservation": enforce_dissolve_pool_refund_conservation,
        "exposed_dissolve_rug_rao": exposed_rao,
    }

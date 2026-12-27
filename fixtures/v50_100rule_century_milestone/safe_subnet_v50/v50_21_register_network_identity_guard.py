#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-021 (RegisterNetworkWithIdentityLockCostFloorAndMetadataBloat)."""
from __future__ import annotations

from typing import Dict


def register_network_with_identity_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_min_network_lock_cost_rao: int = 100_000_000_000,
    v50_max_subnet_identity_meta_bytes: int = 1024,
    v50_enforce_identity_https_only: bool = True,
    v50_enforce_lock_cost_conservation: bool = True,
    v50_min_netreg_rate_limit_blocks: int = 720,
) -> Dict[str, int | bool]:
    """Execute VS-V50-021 (GOVERNANCE_LIFECYCLE) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_min_network_lock_cost_rao < 100_000_000_000)
        or (v50_max_subnet_identity_meta_bytes <= 0 or v50_max_subnet_identity_meta_bytes > 1024)
        or (v50_enforce_identity_https_only is not True)
        or (v50_enforce_lock_cost_conservation is not True)
        or (v50_min_netreg_rate_limit_blocks < 720)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_min_network_lock_cost_rao": v50_min_network_lock_cost_rao,
        "v50_max_subnet_identity_meta_bytes": v50_max_subnet_identity_meta_bytes,
        "v50_enforce_identity_https_only": v50_enforce_identity_https_only,
        "v50_enforce_lock_cost_conservation": v50_enforce_lock_cost_conservation,
        "v50_min_netreg_rate_limit_blocks": v50_min_netreg_rate_limit_blocks,
        "exposed_network_identity_reg_rao": exposed_rao,
    }

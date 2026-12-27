#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-020 (ColdkeySwapArbitrationCancelWindowAndStakeFreezeBypass)."""
from __future__ import annotations

from typing import Dict


def handle_coldkey_swap_arbitration_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_enforce_swap_dispute_lock: bool = True,
    v50_min_swap_cancel_window_blocks: int = 7200,
    v50_enforce_full_stake_freeze_swap: bool = True,
    v50_require_contested_swap_multisig: bool = True,
    v50_min_swap_arbitration_bond_rao: int = 1_000_000_000,
) -> Dict[str, int | bool]:
    """Execute VS-V50-020 (GOVERNANCE_LIFECYCLE) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_enforce_swap_dispute_lock is not True)
        or (v50_min_swap_cancel_window_blocks < 7200)
        or (v50_enforce_full_stake_freeze_swap is not True)
        or (v50_require_contested_swap_multisig is not True)
        or (v50_min_swap_arbitration_bond_rao < 1_000_000_000)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_enforce_swap_dispute_lock": v50_enforce_swap_dispute_lock,
        "v50_min_swap_cancel_window_blocks": v50_min_swap_cancel_window_blocks,
        "v50_enforce_full_stake_freeze_swap": v50_enforce_full_stake_freeze_swap,
        "v50_require_contested_swap_multisig": v50_require_contested_swap_multisig,
        "v50_min_swap_arbitration_bond_rao": v50_min_swap_arbitration_bond_rao,
        "exposed_coldkey_arbitration_rao": exposed_rao,
    }

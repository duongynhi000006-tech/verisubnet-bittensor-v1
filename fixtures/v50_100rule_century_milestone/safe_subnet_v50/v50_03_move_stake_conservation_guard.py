#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-003 (MoveStakeCrossHotkeyPoolConservationAndLimitPriceBypass)."""
from __future__ import annotations

from typing import Dict


def execute_move_stake_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_require_move_stake_coldkey_auth: bool = True,
    v50_max_move_stake_slippage_bps: int = 200,
    v50_min_move_stake_amount_rao: int = 100_000_000,
    v50_enforce_move_stake_dual_pool_k: bool = True,
    v50_min_move_stake_cooldown_blocks: int = 50,
) -> Dict[str, int | bool]:
    """Execute VS-V50-003 (dTAO_ALPHA_POOL) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_require_move_stake_coldkey_auth is not True)
        or (v50_max_move_stake_slippage_bps <= 0 or v50_max_move_stake_slippage_bps > 200)
        or (v50_min_move_stake_amount_rao < 100_000_000)
        or (v50_enforce_move_stake_dual_pool_k is not True)
        or (v50_min_move_stake_cooldown_blocks < 50 or v50_min_move_stake_cooldown_blocks > 720)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_require_move_stake_coldkey_auth": v50_require_move_stake_coldkey_auth,
        "v50_max_move_stake_slippage_bps": v50_max_move_stake_slippage_bps,
        "v50_min_move_stake_amount_rao": v50_min_move_stake_amount_rao,
        "v50_enforce_move_stake_dual_pool_k": v50_enforce_move_stake_dual_pool_k,
        "v50_min_move_stake_cooldown_blocks": v50_min_move_stake_cooldown_blocks,
        "exposed_move_stake_rao": exposed_rao,
    }

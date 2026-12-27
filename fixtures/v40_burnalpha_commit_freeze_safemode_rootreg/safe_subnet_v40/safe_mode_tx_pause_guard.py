#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V40-004 (pallet_safe_mode & pallet_tx_pause)."""
from __future__ import annotations

from typing import Dict

MIN_SAFE_MODE_DURATION_BLOCKS = 360
MAX_SAFE_MODE_DURATION_BLOCKS = 7_200
MIN_SAFE_MODE_ENTER_DEPOSIT_RAO = 100_000_000_000
MIN_SAFE_MODE_REENTRY_COOLDOWN_BLOCKS = 360


def trigger_safe_mode_and_tx_pause(
    netuid: int,
    pool_tvl_rao: int,
    require_safe_mode_triumvirate_quorum_sig: bool = True,
    max_safe_mode_duration_blocks: int = 7200,
    min_safe_mode_enter_deposit_rao: int = 100000000000,
    whitelist_emergency_unstake_escape_hatch: bool = True,
    enforce_safe_mode_reentry_cooldown_blocks: int = 360,
) -> Dict[str, int | bool]:
    """Configure Subtensor pallet_safe_mode & pallet_tx_pause circuit breaker (hardened defaults)."""
    unsafe = (
        (require_safe_mode_triumvirate_quorum_sig is not True)
        or (max_safe_mode_duration_blocks < MIN_SAFE_MODE_DURATION_BLOCKS or max_safe_mode_duration_blocks > MAX_SAFE_MODE_DURATION_BLOCKS)
        or (min_safe_mode_enter_deposit_rao < MIN_SAFE_MODE_ENTER_DEPOSIT_RAO)
        or (whitelist_emergency_unstake_escape_hatch is not True)
        or (enforce_safe_mode_reentry_cooldown_blocks < MIN_SAFE_MODE_REENTRY_COOLDOWN_BLOCKS)
    )
    exposed_rao = (pool_tvl_rao * 2) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "require_safe_mode_triumvirate_quorum_sig": require_safe_mode_triumvirate_quorum_sig,
        "max_safe_mode_duration_blocks": max_safe_mode_duration_blocks,
        "min_safe_mode_enter_deposit_rao": min_safe_mode_enter_deposit_rao,
        "whitelist_emergency_unstake_escape_hatch": whitelist_emergency_unstake_escape_hatch,
        "enforce_safe_mode_reentry_cooldown_blocks": enforce_safe_mode_reentry_cooldown_blocks,
        "exposed_safe_mode_rao": exposed_rao,
    }

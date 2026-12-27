#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V39-004 (set_coldkey_auto_stake_hotkey & unstake_all_alpha)."""
from __future__ import annotations

from typing import Dict

MAX_UNSTAKE_ALL_IMPACT_BPS = 250


def execute_auto_stake_and_unstake_all_alpha(
    netuid: int,
    alpha_balance_rao: int,
    require_auto_stake_coldkey_origin_sig: bool = False,
    enforce_auto_stake_registered_hotkey_check: bool = False,
    enforce_unstake_all_alpha_slippage_guard: bool = False,
    max_unstake_all_alpha_impact_bps: int = 5000,
    enforce_unstake_all_alpha_zero_drift_rao: bool = False,
) -> Dict[str, int | bool]:
    """Configure set_coldkey_auto_stake_hotkey and execute unstake_all_alpha (vulnerable defaults)."""
    drift_rao = max(1, alpha_balance_rao // 1000) if not enforce_unstake_all_alpha_zero_drift_rao else 0
    unsafe = (
        (require_auto_stake_coldkey_origin_sig is not True)
        or (enforce_auto_stake_registered_hotkey_check is not True)
        or (enforce_unstake_all_alpha_slippage_guard is not True)
        or (max_unstake_all_alpha_impact_bps <= 0 or max_unstake_all_alpha_impact_bps > MAX_UNSTAKE_ALL_IMPACT_BPS)
        or (enforce_unstake_all_alpha_zero_drift_rao is not True)
    )
    exposed_rao = (alpha_balance_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "drift_rao": drift_rao,
        "require_auto_stake_coldkey_origin_sig": require_auto_stake_coldkey_origin_sig,
        "enforce_auto_stake_registered_hotkey_check": enforce_auto_stake_registered_hotkey_check,
        "enforce_unstake_all_alpha_slippage_guard": enforce_unstake_all_alpha_slippage_guard,
        "max_unstake_all_alpha_impact_bps": max_unstake_all_alpha_impact_bps,
        "enforce_unstake_all_alpha_zero_drift_rao": enforce_unstake_all_alpha_zero_drift_rao,
        "exposed_auto_stake_unstake_all_rao": exposed_rao,
    }

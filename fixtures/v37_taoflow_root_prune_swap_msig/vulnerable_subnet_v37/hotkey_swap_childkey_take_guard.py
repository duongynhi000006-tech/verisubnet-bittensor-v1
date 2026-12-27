# SPDX-License-Identifier: MIT
"""Vulnerable hotkey_swap_schedule cooldown and childkey_take_rate ceiling guard (VS-V37-004 fixture)."""
from __future__ import annotations

from typing import Dict


def schedule_hotkey_swap_and_childkey_take(
    netuid: int,
    delegated_stake_rao: int,
    proposed_take_bps: int = 1200,
    min_hotkey_swap_schedule_cooldown_blocks: int = 0,
    require_hotkey_swap_schedule_coldkey_auth: bool = False,
    max_childkey_take_rate_bps: int = 5000,
    min_childkey_take_rate_cooldown_blocks: int = 0,
    enforce_childkey_take_rate_effective_next_epoch: bool = False,
) -> Dict[str, int | bool]:
    """Permits zero-cooldown hotkey_swap_schedule rotation, non-coldkey swap auth, > 1800 bps childkey_take_rate, and retroactive skim."""
    guarded = (
        min_hotkey_swap_schedule_cooldown_blocks >= 7200
        and require_hotkey_swap_schedule_coldkey_auth
        and 0 <= max_childkey_take_rate_bps <= 1800
        and min_childkey_take_rate_cooldown_blocks >= 7200
        and enforce_childkey_take_rate_effective_next_epoch
    )
    effective_take_bps = min(max(0, proposed_take_bps), max_childkey_take_rate_bps)
    exposed_swap_take_drain_rao = 0 if guarded else max(0, delegated_stake_rao)
    return {
        "netuid": netuid,
        "effective_take_bps": effective_take_bps,
        "exposed_swap_take_drain_rao": exposed_swap_take_drain_rao,
        "min_hotkey_swap_schedule_cooldown_blocks": min_hotkey_swap_schedule_cooldown_blocks,
        "require_hotkey_swap_schedule_coldkey_auth": require_hotkey_swap_schedule_coldkey_auth,
        "max_childkey_take_rate_bps": max_childkey_take_rate_bps,
        "min_childkey_take_rate_cooldown_blocks": min_childkey_take_rate_cooldown_blocks,
        "enforce_childkey_take_rate_effective_next_epoch": enforce_childkey_take_rate_effective_next_epoch,
    }

# SPDX-License-Identifier: MIT
"""Hardened Bittensor coldkey-swap & childkey-take admin controller (0 FP)."""
from __future__ import annotations

from typing import Dict


def schedule_coldkey_and_childkey_update(
    netuid: int,
    coldkey_swap_cooldown_blocks: int = 36000,
    childkey_take_bps: int = 1800,
    childkey_cooldown_blocks: int = 7200,
    max_childkey_proportion_u16: int = 65535,
    require_coldkey_swap_multisig: bool = True,
) -> Dict[str, int | bool]:
    """Enforces >= 36,000-block swap cooldown, multisig, <= 1800 bps childkey take, and u16 cap."""
    if coldkey_swap_cooldown_blocks < 36_000 or not require_coldkey_swap_multisig:
        raise ValueError("coldkey swap requires >= 36,000-block cooldown and multisig")
    if childkey_take_bps < 0 or childkey_take_bps > 1800 or childkey_cooldown_blocks < 7_200:
        raise ValueError("childkey take exceeds 1800 bps or cooldown < 7200 blocks")
    if max_childkey_proportion_u16 <= 0 or max_childkey_proportion_u16 > 65_535:
        raise ValueError("childkey proportion must be within [1, 65535]")
    return {
        "netuid": netuid,
        "coldkey_swap_cooldown_blocks": coldkey_swap_cooldown_blocks,
        "childkey_take_bps": childkey_take_bps,
        "childkey_cooldown_blocks": childkey_cooldown_blocks,
        "max_childkey_proportion_u16": max_childkey_proportion_u16,
        "require_coldkey_swap_multisig": require_coldkey_swap_multisig,
    }

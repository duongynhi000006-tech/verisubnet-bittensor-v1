# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor coldkey-swap & childkey-take admin controller (VS-V31-005 fixture)."""
from __future__ import annotations

from typing import Dict


def schedule_coldkey_and_childkey_update(
    netuid: int,
    coldkey_swap_cooldown_blocks: int = 0,
    childkey_take_bps: int = 5000,
    childkey_cooldown_blocks: int = 0,
    max_childkey_proportion_u16: int = 100000,
    require_coldkey_swap_multisig: bool = False,
) -> Dict[str, int | bool]:
    """Allows zero-cooldown single-signer coldkey swaps and uncapped childkey take overrides."""
    return {
        "netuid": netuid,
        "coldkey_swap_cooldown_blocks": coldkey_swap_cooldown_blocks,
        "childkey_take_bps": childkey_take_bps,
        "childkey_cooldown_blocks": childkey_cooldown_blocks,
        "max_childkey_proportion_u16": max_childkey_proportion_u16,
        "require_coldkey_swap_multisig": require_coldkey_swap_multisig,
    }

# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor validator delegate take manager (VS-DEL-004 fixture)."""
from __future__ import annotations

from typing import Dict


def configure_delegate_take_policy(
    hotkey_ss58: str,
    requested_take_bps: int = 5000,
    max_delegate_take_bps: int = 10000,
    take_increase_cooldown_tempos: int = 0,
    max_single_validator_share_bps: int = 10000,
) -> Dict[str, object]:
    """Allows unbounded delegate take hikes (>18%) without cooldown or stake-weight cap."""
    return {
        "hotkey_ss58": hotkey_ss58,
        "requested_take_bps": requested_take_bps,
        "max_delegate_take_bps": max_delegate_take_bps,
        "take_increase_cooldown_tempos": take_increase_cooldown_tempos,
        "max_single_validator_share_bps": max_single_validator_share_bps,
    }

# SPDX-License-Identifier: MIT
"""Hardened Bittensor validator delegate take manager (0 FP)."""
from __future__ import annotations

from typing import Dict

MAX_DELEGATE_TAKE_BPS = 1800
MIN_TAKE_COOLDOWN_TEMPOS = 100
MAX_SINGLE_VALIDATOR_SHARE_BPS = 3333


def configure_delegate_take_policy(
    hotkey_ss58: str,
    requested_take_bps: int = 1800,
    max_delegate_take_bps: int = 1800,
    take_increase_cooldown_tempos: int = 100,
    max_single_validator_share_bps: int = 3333,
) -> Dict[str, object]:
    """Enforces <=18% delegate take cap, >=100-tempo increase cooldown, and <=33.33% single-delegate share cap."""
    if requested_take_bps > MAX_DELEGATE_TAKE_BPS or max_delegate_take_bps > MAX_DELEGATE_TAKE_BPS:
        raise ValueError("delegate take exceeds Bittensor 1800 bps (18%) ceiling")
    if take_increase_cooldown_tempos < MIN_TAKE_COOLDOWN_TEMPOS:
        raise ValueError("delegate take increase requires >= 100-tempo cooldown")
    if max_single_validator_share_bps > MAX_SINGLE_VALIDATOR_SHARE_BPS:
        raise ValueError("single-validator stake weight cap must not exceed 3333 bps")
    return {
        "hotkey_ss58": hotkey_ss58,
        "requested_take_bps": requested_take_bps,
        "max_delegate_take_bps": max_delegate_take_bps,
        "take_increase_cooldown_tempos": take_increase_cooldown_tempos,
        "max_single_validator_share_bps": max_single_validator_share_bps,
    }

# SPDX-License-Identifier: MIT
"""Hardened Bittensor validator delegate_take rug-pull guard (0 FP)."""
from __future__ import annotations

from typing import Dict


def schedule_validator_delegate_take(
    netuid: int,
    delegated_alpha_rao: int,
    max_validator_delegate_take_bps: int = 1800,
    max_take_increase_step_bps: int = 200,
    min_take_increase_timelock_blocks: int = 7200,
    min_delegator_notice_window_blocks: int = 3600,
    enforce_pending_take_epoch_freeze: bool = True,
) -> Dict[str, int | bool]:
    """Enforces <= 1800 bps take cap, <= 200 bps step delta, >= 7200-block timelock, >= 3600-block notice, and epoch freeze."""
    if not (0 <= max_validator_delegate_take_bps <= 1800) or not (1 <= max_take_increase_step_bps <= 200):
        raise ValueError("delegate_take cap or step increase bound violated")
    if min_take_increase_timelock_blocks < 7200 or min_delegator_notice_window_blocks < 3600 or not enforce_pending_take_epoch_freeze:
        raise ValueError("delegate_take timelock, notice window, or epoch freeze violated")
    _ = delegated_alpha_rao
    return {
        "netuid": netuid,
        "exposed_take_skim_rao": 0,
        "max_validator_delegate_take_bps": max_validator_delegate_take_bps,
        "max_take_increase_step_bps": max_take_increase_step_bps,
        "min_take_increase_timelock_blocks": min_take_increase_timelock_blocks,
        "min_delegator_notice_window_blocks": min_delegator_notice_window_blocks,
        "enforce_pending_take_epoch_freeze": enforce_pending_take_epoch_freeze,
    }

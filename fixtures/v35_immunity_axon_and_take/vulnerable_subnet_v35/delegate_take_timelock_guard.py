# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor validator delegate_take rug-pull guard (VS-V35-004 fixture)."""
from __future__ import annotations

from typing import Dict


def schedule_validator_delegate_take(
    netuid: int,
    delegated_alpha_rao: int,
    max_validator_delegate_take_bps: int = 5000,
    max_take_increase_step_bps: int = 1800,
    min_take_increase_timelock_blocks: int = 0,
    min_delegator_notice_window_blocks: int = 0,
    enforce_pending_take_epoch_freeze: bool = False,
) -> Dict[str, int | bool]:
    """Permits instantaneous delegate_take hikes lacking timelock, step cap, or delegator notice."""
    guarded = (
        0 <= max_validator_delegate_take_bps <= 1800
        and 1 <= max_take_increase_step_bps <= 200
        and min_take_increase_timelock_blocks >= 7200
        and min_delegator_notice_window_blocks >= 3600
        and enforce_pending_take_epoch_freeze
    )
    exposed_take_skim_rao = 0 if guarded else (delegated_alpha_rao // 20)
    return {
        "netuid": netuid,
        "exposed_take_skim_rao": exposed_take_skim_rao,
        "max_validator_delegate_take_bps": max_validator_delegate_take_bps,
        "max_take_increase_step_bps": max_take_increase_step_bps,
        "min_take_increase_timelock_blocks": min_take_increase_timelock_blocks,
        "min_delegator_notice_window_blocks": min_delegator_notice_window_blocks,
        "enforce_pending_take_epoch_freeze": enforce_pending_take_epoch_freeze,
    }

# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor UID immunity & deregistration slot manager (VS-V32-004 fixture)."""
from __future__ import annotations

from typing import Dict


def process_uid_registration_and_prune(
    netuid: int,
    burn_paid_rao: int,
    respect_immunity_on_prune: bool = False,
    prune_strictly_lowest_non_immune: bool = False,
    min_recycle_burn_rao: int = 0,
    max_regs_per_block: int = 16,
    enable_burn_difficulty_adjustment: bool = False,
) -> Dict[str, int | bool]:
    """Allows immune-UID eviction, arbitrary prune ordering, and cheap registration bursts."""
    return {
        "netuid": netuid,
        "burn_accepted_rao": max(burn_paid_rao, min_recycle_burn_rao),
        "respect_immunity_on_prune": respect_immunity_on_prune,
        "prune_strictly_lowest_non_immune": prune_strictly_lowest_non_immune,
        "min_recycle_burn_rao": min_recycle_burn_rao,
        "max_regs_per_block": max_regs_per_block,
        "enable_burn_difficulty_adjustment": enable_burn_difficulty_adjustment,
    }

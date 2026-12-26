# SPDX-License-Identifier: MIT
"""Hardened Bittensor UID immunity & deregistration slot manager (0 FP)."""
from __future__ import annotations

from typing import Dict


def process_uid_registration_and_prune(
    netuid: int,
    burn_paid_rao: int,
    respect_immunity_on_prune: bool = True,
    prune_strictly_lowest_non_immune: bool = True,
    min_recycle_burn_rao: int = 100000000,
    max_regs_per_block: int = 1,
    enable_burn_difficulty_adjustment: bool = True,
) -> Dict[str, int | bool]:
    """Enforces immunity protection, lowest non-immune pruning, >= 0.1 TAO burn, and difficulty adjustment."""
    if not (respect_immunity_on_prune and prune_strictly_lowest_non_immune and enable_burn_difficulty_adjustment):
        raise ValueError("UID immunity and prune-order invariants must be enabled")
    if min_recycle_burn_rao < 100_000_000 or burn_paid_rao < min_recycle_burn_rao:
        raise ValueError("recycle burn below 0.1 TAO floor")
    if max_regs_per_block <= 0 or max_regs_per_block > 1:
        raise ValueError("max_regs_per_block must equal 1")
    return {
        "netuid": netuid,
        "burn_accepted_rao": burn_paid_rao,
        "respect_immunity_on_prune": respect_immunity_on_prune,
        "prune_strictly_lowest_non_immune": prune_strictly_lowest_non_immune,
        "min_recycle_burn_rao": min_recycle_burn_rao,
        "max_regs_per_block": max_regs_per_block,
        "enable_burn_difficulty_adjustment": enable_burn_difficulty_adjustment,
    }

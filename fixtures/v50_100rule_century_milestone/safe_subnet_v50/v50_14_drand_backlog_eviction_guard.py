#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-014 (DrandPulseBacklogEvictionRoundGapAndQueueStarvation)."""
from __future__ import annotations

from typing import Dict


def manage_drand_timelock_queue_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_max_timelock_queue_per_subnet: int = 256,
    v50_max_drand_missing_round_gap: int = 10,
    v50_min_timelock_commit_deposit_rao: int = 100_000_000,
    v50_enforce_drand_fifo_eviction: bool = True,
    v50_enforce_expired_timelock_gc: bool = True,
) -> Dict[str, int | bool]:
    """Execute VS-V50-014 (COMMIT_REVEAL_DRAND) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_max_timelock_queue_per_subnet <= 0 or v50_max_timelock_queue_per_subnet > 256)
        or (v50_max_drand_missing_round_gap <= 0 or v50_max_drand_missing_round_gap > 10)
        or (v50_min_timelock_commit_deposit_rao < 100_000_000)
        or (v50_enforce_drand_fifo_eviction is not True)
        or (v50_enforce_expired_timelock_gc is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_max_timelock_queue_per_subnet": v50_max_timelock_queue_per_subnet,
        "v50_max_drand_missing_round_gap": v50_max_drand_missing_round_gap,
        "v50_min_timelock_commit_deposit_rao": v50_min_timelock_commit_deposit_rao,
        "v50_enforce_drand_fifo_eviction": v50_enforce_drand_fifo_eviction,
        "v50_enforce_expired_timelock_gc": v50_enforce_expired_timelock_gc,
        "exposed_drand_queue_starvation_rao": exposed_rao,
    }

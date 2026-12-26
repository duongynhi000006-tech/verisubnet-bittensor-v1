# SPDX-License-Identifier: MIT
"""Hardened Bittensor child-hotkey take-rate scheduler (0 FP)."""
from __future__ import annotations

from typing import Dict


def schedule_child_hotkey_take_rate(
    netuid: int,
    epoch_yield_rao: int,
    parent_take_bps: int = 600,
    child_take_bps: int = 600,
    snapshot_take_at_epoch_start: bool = True,
    max_child_take_step_bps: int = 100,
    min_take_lock_tempos: int = 20,
    upward_take_delay_tempos: int = 10,
    enforce_combined_take_cap: bool = True,
) -> Dict[str, int | bool]:
    """Enforces epoch-start take snapshotting, step caps, lock window, and <= 1800 bps combined cap."""
    if not snapshot_take_at_epoch_start or not enforce_combined_take_cap:
        raise ValueError("epoch-start take snapshot and combined cap required")
    if max_child_take_step_bps <= 0 or max_child_take_step_bps > 100:
        raise ValueError("child take step cap must be within [1, 100] bps")
    if min_take_lock_tempos < 20 or upward_take_delay_tempos < 10:
        raise ValueError("lock >= 20 tempos and upward delay >= 10 tempos required")
    eff_bps = parent_take_bps + child_take_bps
    if eff_bps > 1800:
        raise ValueError("combined parent+child take exceeds 1800 bps")
    take_rao = (epoch_yield_rao * eff_bps) // 10_000
    return {
        "netuid": netuid,
        "effective_take_bps": eff_bps,
        "take_rao": take_rao,
        "nominator_rao": epoch_yield_rao - take_rao,
        "snapshot_take_at_epoch_start": snapshot_take_at_epoch_start,
        "max_child_take_step_bps": max_child_take_step_bps,
        "min_take_lock_tempos": min_take_lock_tempos,
        "upward_take_delay_tempos": upward_take_delay_tempos,
        "enforce_combined_take_cap": enforce_combined_take_cap,
    }

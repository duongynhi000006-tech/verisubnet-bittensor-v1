# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor child-hotkey take-rate scheduler (VS-V32-002 fixture)."""
from __future__ import annotations

from typing import Dict


def schedule_child_hotkey_take_rate(
    netuid: int,
    epoch_yield_rao: int,
    parent_take_bps: int = 600,
    child_take_bps: int = 600,
    snapshot_take_at_epoch_start: bool = False,
    max_child_take_step_bps: int = 1800,
    min_take_lock_tempos: int = 1,
    upward_take_delay_tempos: int = 0,
    enforce_combined_take_cap: bool = False,
) -> Dict[str, int | bool]:
    """Permits payout-boundary child-take oscillation and uncapped multi-hop take cascades."""
    eff_bps = min(1800, parent_take_bps + child_take_bps) if enforce_combined_take_cap else (parent_take_bps + child_take_bps)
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

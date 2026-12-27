#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V40-003 (admin_freeze_window tempo-boundary lock)."""
from __future__ import annotations

from typing import Dict

MIN_ADMIN_FREEZE_WINDOW_BLOCKS = 10
MAX_ADMIN_FREEZE_WINDOW_BLOCKS = 120


def configure_admin_freeze_window(
    netuid: int,
    epoch_emission_rao: int,
    blocks_until_tempo_end: int = 30,
    require_admin_freeze_governance_sig: bool = False,
    min_admin_freeze_window_blocks: int = 0,
    max_admin_freeze_window_blocks: int = 1000,
    enforce_tempo_boundary_hyperparam_lock: bool = False,
    reject_freeze_window_bypass_via_batch: bool = False,
) -> Dict[str, int | bool]:
    """Configure pallet_admin_utils::sudo_set_admin_freeze_window (vulnerable defaults)."""
    unsafe = (
        (require_admin_freeze_governance_sig is not True)
        or (min_admin_freeze_window_blocks < MIN_ADMIN_FREEZE_WINDOW_BLOCKS or min_admin_freeze_window_blocks > MAX_ADMIN_FREEZE_WINDOW_BLOCKS)
        or (max_admin_freeze_window_blocks < min_admin_freeze_window_blocks or max_admin_freeze_window_blocks > MAX_ADMIN_FREEZE_WINDOW_BLOCKS)
        or (enforce_tempo_boundary_hyperparam_lock is not True)
        or (reject_freeze_window_bypass_via_batch is not True)
    )
    exposed_rao = (epoch_emission_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "blocks_until_tempo_end": int(blocks_until_tempo_end),
        "require_admin_freeze_governance_sig": require_admin_freeze_governance_sig,
        "min_admin_freeze_window_blocks": min_admin_freeze_window_blocks,
        "max_admin_freeze_window_blocks": max_admin_freeze_window_blocks,
        "enforce_tempo_boundary_hyperparam_lock": enforce_tempo_boundary_hyperparam_lock,
        "reject_freeze_window_bypass_via_batch": reject_freeze_window_bypass_via_batch,
        "exposed_admin_freeze_rao": exposed_rao,
    }

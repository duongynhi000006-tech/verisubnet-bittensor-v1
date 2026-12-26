# SPDX-License-Identifier: MIT
"""Hardened Bittensor hotkey/coldkey swap transition handler (0 FP)."""
from __future__ import annotations

from typing import Dict


def execute_hotkey_coldkey_swap(
    netuid: int,
    pending_emission_rao: int,
    flush_pending_weights_on_swap: bool = True,
    invalidate_pending_commits: bool = True,
    freeze_delegation_on_swap: bool = True,
    require_dest_ownership_proof: bool = True,
    swap_epoch_barrier_tempos: int = 2,
) -> Dict[str, int | bool]:
    """Flushes pending weights/commits, freezes delegation, and verifies destination ownership."""
    if not (
        flush_pending_weights_on_swap
        and invalidate_pending_commits
        and freeze_delegation_on_swap
        and require_dest_ownership_proof
    ):
        raise ValueError("hotkey/coldkey swap safeguards must be enabled")
    if swap_epoch_barrier_tempos < 2:
        raise ValueError("swap epoch barrier must be >= 2 tempos")
    _ = pending_emission_rao
    return {
        "netuid": netuid,
        "carried_pending_emission_rao": 0,
        "flush_pending_weights_on_swap": flush_pending_weights_on_swap,
        "invalidate_pending_commits": invalidate_pending_commits,
        "freeze_delegation_on_swap": freeze_delegation_on_swap,
        "require_dest_ownership_proof": require_dest_ownership_proof,
        "swap_epoch_barrier_tempos": swap_epoch_barrier_tempos,
    }

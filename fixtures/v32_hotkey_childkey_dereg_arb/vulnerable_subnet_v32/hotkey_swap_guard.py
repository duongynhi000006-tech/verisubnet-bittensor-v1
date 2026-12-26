# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor hotkey/coldkey swap transition handler (VS-V32-001 fixture)."""
from __future__ import annotations

from typing import Dict


def execute_hotkey_coldkey_swap(
    netuid: int,
    pending_emission_rao: int,
    flush_pending_weights_on_swap: bool = False,
    invalidate_pending_commits: bool = False,
    freeze_delegation_on_swap: bool = False,
    require_dest_ownership_proof: bool = False,
    swap_epoch_barrier_tempos: int = 0,
) -> Dict[str, int | bool]:
    """Carries over pending weights and redirects active delegation without swap safeguards."""
    carried_rao = 0 if flush_pending_weights_on_swap else pending_emission_rao
    return {
        "netuid": netuid,
        "carried_pending_emission_rao": carried_rao,
        "flush_pending_weights_on_swap": flush_pending_weights_on_swap,
        "invalidate_pending_commits": invalidate_pending_commits,
        "freeze_delegation_on_swap": freeze_delegation_on_swap,
        "require_dest_ownership_proof": require_dest_ownership_proof,
        "swap_epoch_barrier_tempos": swap_epoch_barrier_tempos,
    }

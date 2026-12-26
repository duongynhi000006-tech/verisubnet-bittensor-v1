# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Commit-Reveal v3 Drand timelock reveal handler (VS-V33-001 fixture)."""
from __future__ import annotations

from typing import Dict


def verify_crv3_drand_weight_reveal(
    netuid: int,
    epoch_emission_rao: int,
    verify_drand_pulse_signature: bool = False,
    reject_replayed_drand_round: bool = False,
    min_reveal_delay_blocks: int = 0,
    max_reveal_window_blocks: int = 5000,
    slash_unrevealed_commit_bps: int = 0,
) -> Dict[str, int | bool]:
    """Permits Drand pulse replay, premature reveal, and unslashed reveal-window griefing."""
    leaked_rao = (
        0
        if (
            verify_drand_pulse_signature
            and reject_replayed_drand_round
            and min_reveal_delay_blocks >= 360
            and 180 <= max_reveal_window_blocks <= 720
            and 500 <= slash_unrevealed_commit_bps <= 2500
        )
        else epoch_emission_rao
    )
    return {
        "netuid": netuid,
        "leaked_weight_capture_rao": leaked_rao,
        "verify_drand_pulse_signature": verify_drand_pulse_signature,
        "reject_replayed_drand_round": reject_replayed_drand_round,
        "min_reveal_delay_blocks": min_reveal_delay_blocks,
        "max_reveal_window_blocks": max_reveal_window_blocks,
        "slash_unrevealed_commit_bps": slash_unrevealed_commit_bps,
    }

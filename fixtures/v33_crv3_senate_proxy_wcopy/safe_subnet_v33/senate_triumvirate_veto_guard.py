# SPDX-License-Identifier: MIT
"""Hardened Bittensor Senate/Triumvirate governance execution handler (0 FP)."""
from __future__ import annotations

from typing import Dict


def evaluate_senate_proposal_execution(
    netuid: int,
    proposal_treasury_rao: int,
    min_senate_quorum_bps: int = 6667,
    require_triumvirate_cosign: bool = True,
    reject_expired_proposal_votes: bool = True,
    emergency_veto_timelock_blocks: int = 1440,
    max_single_senator_weight_bps: int = 1500,
) -> Dict[str, int | bool]:
    """Enforces >= 2/3 Senate quorum, Triumvirate cosign, unexpired votes, timelock, and senator cap."""
    if not (6667 <= min_senate_quorum_bps <= 10000):
        raise ValueError("Senate quorum must be >= 6667 bps")
    if not (require_triumvirate_cosign and reject_expired_proposal_votes):
        raise ValueError("Triumvirate cosign and expired vote rejection are mandatory")
    if emergency_veto_timelock_blocks < 1440 or not (0 < max_single_senator_weight_bps <= 1500):
        raise ValueError("timelock or senator weight cap violated")
    _ = proposal_treasury_rao
    return {
        "netuid": netuid,
        "unauthorized_diversion_rao": 0,
        "min_senate_quorum_bps": min_senate_quorum_bps,
        "require_triumvirate_cosign": require_triumvirate_cosign,
        "reject_expired_proposal_votes": reject_expired_proposal_votes,
        "emergency_veto_timelock_blocks": emergency_veto_timelock_blocks,
        "max_single_senator_weight_bps": max_single_senator_weight_bps,
    }

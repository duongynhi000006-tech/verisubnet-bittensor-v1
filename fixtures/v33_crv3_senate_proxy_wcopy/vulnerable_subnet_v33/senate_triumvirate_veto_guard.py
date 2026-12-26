# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Senate/Triumvirate governance execution handler (VS-V33-002 fixture)."""
from __future__ import annotations

from typing import Dict


def evaluate_senate_proposal_execution(
    netuid: int,
    proposal_treasury_rao: int,
    min_senate_quorum_bps: int = 2500,
    require_triumvirate_cosign: bool = False,
    reject_expired_proposal_votes: bool = False,
    emergency_veto_timelock_blocks: int = 0,
    max_single_senator_weight_bps: int = 5000,
) -> Dict[str, int | bool]:
    """Allows low-quorum proposal spoofing, emergency veto bypass, and expired vote reuse."""
    diverted_rao = (
        0
        if (
            6667 <= min_senate_quorum_bps <= 10000
            and require_triumvirate_cosign
            and reject_expired_proposal_votes
            and emergency_veto_timelock_blocks >= 1440
            and 0 < max_single_senator_weight_bps <= 1500
        )
        else proposal_treasury_rao
    )
    return {
        "netuid": netuid,
        "unauthorized_diversion_rao": diverted_rao,
        "min_senate_quorum_bps": min_senate_quorum_bps,
        "require_triumvirate_cosign": require_triumvirate_cosign,
        "reject_expired_proposal_votes": reject_expired_proposal_votes,
        "emergency_veto_timelock_blocks": emergency_veto_timelock_blocks,
        "max_single_senator_weight_bps": max_single_senator_weight_bps,
    }

# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor set_weights/commit_weights bribery & copy-weighting handler (VS-V34-004 fixture)."""
from __future__ import annotations

from typing import Dict


def validate_neuron_weight_submission(
    netuid: int,
    epoch_reward_rao: int,
    require_commit_weights_before_set: bool = False,
    max_bribe_weight_divergence_bps: int = 5000,
    max_copy_weight_cosine_bps: int = 9950,
    min_commit_salt_entropy_bits: int = 32,
    slash_bribed_validator_stake_bps: int = 0,
) -> Dict[str, int | bool]:
    """Permits commit_weights bypass, off-chain weight-set bribery, and copy-weighting collusion."""
    bribe_capture_rao = (
        0
        if (
            require_commit_weights_before_set
            and 1 <= max_bribe_weight_divergence_bps <= 1500
            and 1 <= max_copy_weight_cosine_bps <= 9000
            and min_commit_salt_entropy_bits >= 256
            and 500 <= slash_bribed_validator_stake_bps <= 2500
        )
        else epoch_reward_rao
    )
    return {
        "netuid": netuid,
        "exposed_bribe_capture_rao": bribe_capture_rao,
        "require_commit_weights_before_set": require_commit_weights_before_set,
        "max_bribe_weight_divergence_bps": max_bribe_weight_divergence_bps,
        "max_copy_weight_cosine_bps": max_copy_weight_cosine_bps,
        "min_commit_salt_entropy_bits": min_commit_salt_entropy_bits,
        "slash_bribed_validator_stake_bps": slash_bribed_validator_stake_bps,
    }

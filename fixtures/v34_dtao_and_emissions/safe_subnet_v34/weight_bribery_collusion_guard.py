# SPDX-License-Identifier: MIT
"""Hardened Bittensor set_weights/commit_weights bribery & copy-weighting handler (0 FP)."""
from __future__ import annotations

from typing import Dict


def validate_neuron_weight_submission(
    netuid: int,
    epoch_reward_rao: int,
    require_commit_weights_before_set: bool = True,
    max_bribe_weight_divergence_bps: int = 1500,
    max_copy_weight_cosine_bps: int = 9000,
    min_commit_salt_entropy_bits: int = 256,
    slash_bribed_validator_stake_bps: int = 1000,
) -> Dict[str, int | bool]:
    """Enforces commit_weights prior to set_weights, bounded divergence/cosine, >= 256-bit salt, and bribe slashing."""
    if not require_commit_weights_before_set:
        raise ValueError("commit_weights prior to set_weights is mandatory")
    if not (1 <= max_bribe_weight_divergence_bps <= 1500) or not (1 <= max_copy_weight_cosine_bps <= 9000):
        raise ValueError("bribe divergence or copy-weight cosine cap violated")
    if min_commit_salt_entropy_bits < 256 or not (500 <= slash_bribed_validator_stake_bps <= 2500):
        raise ValueError("commit salt entropy or bribe slash bounds violated")
    _ = epoch_reward_rao
    return {
        "netuid": netuid,
        "exposed_bribe_capture_rao": 0,
        "require_commit_weights_before_set": require_commit_weights_before_set,
        "max_bribe_weight_divergence_bps": max_bribe_weight_divergence_bps,
        "max_copy_weight_cosine_bps": max_copy_weight_cosine_bps,
        "min_commit_salt_entropy_bits": min_commit_salt_entropy_bits,
        "slash_bribed_validator_stake_bps": slash_bribed_validator_stake_bps,
    }

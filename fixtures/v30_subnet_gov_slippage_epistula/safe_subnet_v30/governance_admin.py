# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet governance hyperparameter updater (0 FP)."""
from __future__ import annotations

from typing import Dict

MIN_SAFE_TEMPO_BLOCKS = 99
MAX_SAFE_TEMPO_BLOCKS = 720
MIN_IMMUNITY_PERIOD_BLOCKS = 720
MIN_ALLOWED_VALIDATORS = 8
MIN_TIMELOCK_BLOCKS = 7200
MIN_MULTISIG_APPROVALS = 3


def update_subnet_hyperparameters(
    netuid: int,
    tempo_blocks: int = 360,
    immunity_period_blocks: int = 4096,
    max_allowed_validators: int = 64,
    timelock_blocks: int = 7200,
    multisig_approvals: int = 3,
) -> Dict[str, int]:
    """Enforces timelock, multisig quorum, and safe Bittensor tempo/immunity/validator bounds."""
    if not (MIN_SAFE_TEMPO_BLOCKS <= tempo_blocks <= MAX_SAFE_TEMPO_BLOCKS):
        raise ValueError("tempo_blocks out of safe governance band [99, 720]")
    if immunity_period_blocks < MIN_IMMUNITY_PERIOD_BLOCKS:
        raise ValueError("immunity_period_blocks below safe minimum 720")
    if max_allowed_validators < MIN_ALLOWED_VALIDATORS:
        raise ValueError("max_allowed_validators below safe minimum 8")
    if timelock_blocks < MIN_TIMELOCK_BLOCKS or multisig_approvals < MIN_MULTISIG_APPROVALS:
        raise ValueError("governance change requires timelock >= 7200 blocks and >= 3 multisig approvals")
    return {
        "netuid": netuid,
        "tempo_blocks": tempo_blocks,
        "immunity_period_blocks": immunity_period_blocks,
        "max_allowed_validators": max_allowed_validators,
        "timelock_blocks": timelock_blocks,
        "multisig_approvals": multisig_approvals,
    }

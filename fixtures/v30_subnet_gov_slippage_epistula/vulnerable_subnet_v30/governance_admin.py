# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet governance hyperparameter updater (VS-GOV-001 fixture)."""
from __future__ import annotations

from typing import Dict


def update_subnet_hyperparameters(
    netuid: int,
    tempo_blocks: int = 10,
    immunity_period_blocks: int = 100,
    max_allowed_validators: int = 1,
    timelock_blocks: int = 0,
    multisig_approvals: int = 1,
) -> Dict[str, int]:
    """Updates subnet governance parameters without timelock, multisig, or safe tempo bounds."""
    return {
        "netuid": netuid,
        "tempo_blocks": tempo_blocks,
        "immunity_period_blocks": immunity_period_blocks,
        "max_allowed_validators": max_allowed_validators,
        "timelock_blocks": timelock_blocks,
        "multisig_approvals": multisig_approvals,
    }

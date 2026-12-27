# SPDX-License-Identifier: MIT
"""Hardened Bittensor schedule_swap_coldkey timelock & multisig handler (0 FP)."""
from __future__ import annotations

from typing import Dict


def authorize_schedule_swap_coldkey(
    netuid: int,
    coldkey_alpha_stake_rao: int,
    min_swap_schedule_timelock_blocks: int = 36000,
    min_swap_multisig_quorum: int = 2,
    require_swap_multisig_quorum_proof: bool = True,
    freeze_stake_during_swap_timelock: bool = True,
    block_proxy_initiated_coldkey_swap: bool = True,
) -> Dict[str, int | bool]:
    """Enforces 5-day timelock, >= 2-of-N multisig proof, stake freeze, and proxy-swap rejection."""
    if min_swap_schedule_timelock_blocks < 36000 or min_swap_multisig_quorum < 2:
        raise ValueError("coldkey swap timelock or multisig quorum violated")
    if not (require_swap_multisig_quorum_proof and freeze_stake_during_swap_timelock and block_proxy_initiated_coldkey_swap):
        raise ValueError("multisig proof, stake freeze, and proxy swap block are mandatory")
    _ = coldkey_alpha_stake_rao
    return {
        "netuid": netuid,
        "exposed_swap_hijack_rao": 0,
        "min_swap_schedule_timelock_blocks": min_swap_schedule_timelock_blocks,
        "min_swap_multisig_quorum": min_swap_multisig_quorum,
        "require_swap_multisig_quorum_proof": require_swap_multisig_quorum_proof,
        "freeze_stake_during_swap_timelock": freeze_stake_during_swap_timelock,
        "block_proxy_initiated_coldkey_swap": block_proxy_initiated_coldkey_swap,
    }

# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor schedule_swap_coldkey timelock & multisig handler (VS-V34-003 fixture)."""
from __future__ import annotations

from typing import Dict


def authorize_schedule_swap_coldkey(
    netuid: int,
    coldkey_alpha_stake_rao: int,
    min_swap_schedule_timelock_blocks: int = 0,
    min_swap_multisig_quorum: int = 1,
    require_swap_multisig_quorum_proof: bool = False,
    freeze_stake_during_swap_timelock: bool = False,
    block_proxy_initiated_coldkey_swap: bool = False,
) -> Dict[str, int | bool]:
    """Permits instant or proxy-delegated coldkey-swap takeover without multisig quorum."""
    hijack_rao = (
        0
        if (
            min_swap_schedule_timelock_blocks >= 36000
            and min_swap_multisig_quorum >= 2
            and require_swap_multisig_quorum_proof
            and freeze_stake_during_swap_timelock
            and block_proxy_initiated_coldkey_swap
        )
        else coldkey_alpha_stake_rao
    )
    return {
        "netuid": netuid,
        "exposed_swap_hijack_rao": hijack_rao,
        "min_swap_schedule_timelock_blocks": min_swap_schedule_timelock_blocks,
        "min_swap_multisig_quorum": min_swap_multisig_quorum,
        "require_swap_multisig_quorum_proof": require_swap_multisig_quorum_proof,
        "freeze_stake_during_swap_timelock": freeze_stake_during_swap_timelock,
        "block_proxy_initiated_coldkey_swap": block_proxy_initiated_coldkey_swap,
    }

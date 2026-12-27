#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Entrypoints (CROSS_PALLET_STAKING_GRAPH): calls routers/domain_f_staking_router.py."""
from __future__ import annotations

from typing import Dict

from routers.domain_f_staking_router import route_move_to_coldkey_swap_v60, route_multihop_stake_swap_loop_v60, route_proxy_announce_unstake_v60, route_multiblock_autostake_recycle_v60, route_root_claim_to_recycle_v60


def entry_cross_pallet_move_and_swap_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-001 (CrossPalletMoveStakeToSwapColdkeyRaceChain)."""
    return route_move_to_coldkey_swap_v60(netuid, block_number, exposed_stake_rao)

def entry_multihop_stake_swap_loop_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-002 (MultiHopAddRemoveSwapStakeArbitrageLoopChain)."""
    return route_multihop_stake_swap_loop_v60(netuid, block_number, exposed_stake_rao)

def entry_proxy_announce_unstake_drain_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-003 (CrossPalletProxyAnnounceToUnstakeAllDrainChain)."""
    return route_proxy_announce_unstake_v60(netuid, block_number, exposed_stake_rao)

def entry_multiblock_autostake_recycle_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-004 (MultiBlockAutoStakeRecyclingFeeEvasionChain)."""
    return route_multiblock_autostake_recycle_v60(netuid, block_number, exposed_stake_rao)

def entry_root_register_claim_siphon_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-005 (RootRegisterToAlphaClaimTypeSiphonChain)."""
    return route_root_claim_to_recycle_v60(netuid, block_number, exposed_stake_rao)

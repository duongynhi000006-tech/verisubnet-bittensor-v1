#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor V6.0 Cross-Pallet/Cross-VM Routers (CROSS_PALLET_STAKING_GRAPH)."""
from __future__ import annotations

from typing import Dict

from guards.domain_f_staking_guards import guard_v60_001_move_coldkey_race, guard_v60_002_multihop_arb_loop, guard_v60_003_proxy_unstake_drain, guard_v60_004_autostake_fee_evasion, guard_v60_005_root_claim_siphon
from sinks.domain_f_staking_sinks import sink_move_to_coldkey_swap_v60, sink_multihop_stake_swap_loop_v60, sink_proxy_announce_unstake_v60, sink_multiblock_autostake_recycle_v60, sink_root_claim_to_recycle_v60


def route_move_to_coldkey_swap_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-001 (pallet_subtensor::move_stake -> pallet_dtao_amm::reserve_pool -> pallet_subtensor::schedule_swap_coldkey)."""
    _g = guard_v60_001_move_coldkey_race(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_move_to_coldkey_swap_v60(netuid, block_number, exposed_stake_rao)

def route_multihop_stake_swap_loop_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-002 (pallet_subtensor::add_stake_limit -> pallet_subtensor::swap_stake_limit -> pallet_subtensor::remove_stake_limit)."""
    _g = guard_v60_002_multihop_arb_loop(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_multihop_stake_swap_loop_v60(netuid, block_number, exposed_stake_rao)

def route_proxy_announce_unstake_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-003 (pallet_proxy::announce -> pallet_subtensor::unstake_all_alpha -> pallet_subtensor::transfer_stake)."""
    _g = guard_v60_003_proxy_unstake_drain(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_proxy_announce_unstake_v60(netuid, block_number, exposed_stake_rao)

def route_multiblock_autostake_recycle_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-004 (pallet_subtensor::recycle_alpha -> pallet_subtensor::set_auto_stake -> pallet_dtao_amm::fee_vault)."""
    _g = guard_v60_004_autostake_fee_evasion(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_multiblock_autostake_recycle_v60(netuid, block_number, exposed_stake_rao)

def route_root_claim_to_recycle_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-005 (pallet_subtensor::root_register -> pallet_subtensor::set_root_claim_type -> pallet_subtensor::recycle_alpha)."""
    _g = guard_v60_005_root_claim_siphon(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_root_claim_to_recycle_v60(netuid, block_number, exposed_stake_rao)

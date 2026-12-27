#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor V6.0 Cross-Pallet/Cross-VM Routers (CHILDKEY_YUMA_INTERPROC_GRAPH)."""
from __future__ import annotations

from typing import Dict

from guards.domain_g_childkey_yuma_guards import guard_v60_006_childkey_cascade_cycle, guard_v60_007_hotkey_swap_bond, guard_v60_008_crv3_liquid_alpha, guard_v60_009_yuma_bonds_reset, guard_v60_010_vpermit_dividend
from sinks.domain_g_childkey_yuma_sinks import sink_childkey_dag_cascade_v60, sink_hotkey_swap_to_yuma_bond_v60, sink_crv3_batch_to_liquid_alpha_v60, sink_min_weights_to_bonds_reset_v60, sink_vpermit_to_dividend_payout_v60


def route_childkey_dag_cascade_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-006 (pallet_subtensor::set_children -> pallet_subtensor::set_childkey_take -> pallet_yuma::dividend_router)."""
    _g = guard_v60_006_childkey_cascade_cycle(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_childkey_dag_cascade_v60(netuid, block_number, exposed_stake_rao)

def route_hotkey_swap_to_yuma_bond_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-007 (pallet_subtensor::swap_hotkey -> pallet_subtensor::set_weights -> pallet_yuma::bond_ema)."""
    _g = guard_v60_007_hotkey_swap_bond(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_hotkey_swap_to_yuma_bond_v60(netuid, block_number, exposed_stake_rao)

def route_crv3_batch_to_liquid_alpha_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-008 (pallet_subtensor::batch_commit_crv3_weights -> pallet_subtensor::reveal_mechanism_weights -> pallet_yuma::liquid_alpha)."""
    _g = guard_v60_008_crv3_liquid_alpha(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_crv3_batch_to_liquid_alpha_v60(netuid, block_number, exposed_stake_rao)

def route_min_weights_to_bonds_reset_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-009 (pallet_subtensor::set_min_allowed_weights -> pallet_subtensor::set_bonds_reset_on -> pallet_yuma::consensus_clip)."""
    _g = guard_v60_009_yuma_bonds_reset(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_min_weights_to_bonds_reset_v60(netuid, block_number, exposed_stake_rao)

def route_vpermit_to_dividend_payout_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-010 (pallet_subtensor::vpermit_top64 -> pallet_yuma::u16_normalize -> pallet_yuma::dividend_payout)."""
    _g = guard_v60_010_vpermit_dividend(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_vpermit_to_dividend_payout_v60(netuid, block_number, exposed_stake_rao)

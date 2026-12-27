#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor V6.0 Cross-Pallet/Cross-VM Routers (GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH)."""
from __future__ import annotations

from typing import Dict

from guards.domain_j_gov_lifecycle_guards import guard_v60_021_freeze_dissolve_escrow, guard_v60_022_reg_immunity_squeeze, guard_v60_023_axon_epistula_chain, guard_v60_024_safemode_drand, guard_v60_025_senate_ownercut
from sinks.domain_j_gov_lifecycle_sinks import sink_freeze_to_dissolve_escrow_v60, sink_reg_burst_to_prune_uid_v60, sink_axon_ssrf_to_epistula_v60, sink_safemode_to_drand_queue_v60, sink_senate_to_ownercut_startcall_v60


def route_freeze_to_dissolve_escrow_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-021 (pallet_subtensor::admin_freeze_window -> pallet_subtensor::dissolve_network -> pallet_crowdloan::escrow_refund)."""
    _g = guard_v60_021_freeze_dissolve_escrow(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_freeze_to_dissolve_escrow_v60(netuid, block_number, exposed_stake_rao)

def route_reg_burst_to_prune_uid_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-022 (pallet_subtensor::pow_register -> pallet_subtensor::burned_register -> pallet_subtensor::prune_uid)."""
    _g = guard_v60_022_reg_immunity_squeeze(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_reg_burst_to_prune_uid_v60(netuid, block_number, exposed_stake_rao)

def route_axon_ssrf_to_epistula_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-023 (pallet_subtensor::serve_axon -> pallet_subtensor::serve_prometheus -> dendrite_epistula::rpc_dispatch)."""
    _g = guard_v60_023_axon_epistula_chain(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_axon_ssrf_to_epistula_v60(netuid, block_number, exposed_stake_rao)

def route_safemode_to_drand_queue_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-024 (pallet_safe_mode::enter_pause -> pallet_drand::timelock_queue -> pallet_subtensor::reveal_weights)."""
    _g = guard_v60_024_safemode_drand(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_safemode_to_drand_queue_v60(netuid, block_number, exposed_stake_rao)

def route_senate_to_ownercut_startcall_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-025 (pallet_senate::fast_track -> pallet_subtensor::set_subnet_owner_cut -> pallet_subtensor::start_call)."""
    _g = guard_v60_025_senate_ownercut(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_senate_to_ownercut_startcall_v60(netuid, block_number, exposed_stake_rao)

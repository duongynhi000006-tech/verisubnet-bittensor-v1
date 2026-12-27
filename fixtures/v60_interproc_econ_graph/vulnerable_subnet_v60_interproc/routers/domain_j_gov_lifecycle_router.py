#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Cross-Pallet/Cross-VM Routers (GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH)."""
from __future__ import annotations

from typing import Dict

from sinks.domain_j_gov_lifecycle_sinks import sink_freeze_to_dissolve_escrow_v60, sink_reg_burst_to_prune_uid_v60, sink_axon_ssrf_to_epistula_v60, sink_safemode_to_drand_queue_v60, sink_senate_to_ownercut_startcall_v60


def route_freeze_to_dissolve_escrow_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-021 (pallet_subtensor::admin_freeze_window -> pallet_subtensor::dissolve_network -> pallet_crowdloan::escrow_refund)."""
    return sink_freeze_to_dissolve_escrow_v60(netuid, block_number, exposed_stake_rao)

def route_reg_burst_to_prune_uid_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-022 (pallet_subtensor::pow_register -> pallet_subtensor::burned_register -> pallet_subtensor::prune_uid)."""
    return sink_reg_burst_to_prune_uid_v60(netuid, block_number, exposed_stake_rao)

def route_axon_ssrf_to_epistula_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-023 (pallet_subtensor::serve_axon -> pallet_subtensor::serve_prometheus -> dendrite_epistula::rpc_dispatch)."""
    return sink_axon_ssrf_to_epistula_v60(netuid, block_number, exposed_stake_rao)

def route_safemode_to_drand_queue_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-024 (pallet_safe_mode::enter_pause -> pallet_drand::timelock_queue -> pallet_subtensor::reveal_weights)."""
    return sink_safemode_to_drand_queue_v60(netuid, block_number, exposed_stake_rao)

def route_senate_to_ownercut_startcall_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-025 (pallet_senate::fast_track -> pallet_subtensor::set_subnet_owner_cut -> pallet_subtensor::start_call)."""
    return sink_senate_to_ownercut_startcall_v60(netuid, block_number, exposed_stake_rao)

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor V6.0 Cross-Pallet/Cross-VM Routers (DTAO_AMM_MULTIBLOCK_REPLAY)."""
from __future__ import annotations

from typing import Dict

from guards.domain_h_dtao_replay_guards import guard_v60_011_multiblock_sandwich, guard_v60_012_moving_alpha_ema, guard_v60_013_clmm_jit_skim, guard_v60_014_overhang_drain, guard_v60_015_mevshield_batch
from sinks.domain_h_dtao_replay_sinks import sink_multiblock_twap_sandwich_v60, sink_moving_alpha_to_taoflow_v60, sink_clmm_jit_mint_burn_v60, sink_overhang_drain_cascade_v60, sink_mevshield_to_batch_v60


def route_multiblock_twap_sandwich_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-011 (pallet_dtao_amm::add_stake_limit -> pallet_dtao_amm::twap_oracle -> pallet_dtao_amm::remove_stake_limit)."""
    _g = guard_v60_011_multiblock_sandwich(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_multiblock_twap_sandwich_v60(netuid, block_number, exposed_stake_rao)

def route_moving_alpha_to_taoflow_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-012 (pallet_subtensor::subnet_moving_alpha -> pallet_dtao_amm::ema_oracle -> pallet_subtensor::tao_flow_emissions)."""
    _g = guard_v60_012_moving_alpha_ema(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_moving_alpha_to_taoflow_v60(netuid, block_number, exposed_stake_rao)

def route_clmm_jit_mint_burn_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-013 (pallet_dtao_clmm::add_liquidity -> pallet_dtao_clmm::tick_swap -> pallet_dtao_clmm::remove_liquidity)."""
    _g = guard_v60_013_clmm_jit_skim(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_clmm_jit_mint_burn_v60(netuid, block_number, exposed_stake_rao)

def route_overhang_drain_cascade_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-014 (pallet_subtensor::burn_alpha -> pallet_subtensor::recycle_alpha -> pallet_dtao_amm::remove_stake_limit)."""
    _g = guard_v60_014_overhang_drain(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_overhang_drain_cascade_v60(netuid, block_number, exposed_stake_rao)

def route_mevshield_to_batch_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-015 (pallet_mev_shield::submit_encrypted -> pallet_utility::batch_all -> pallet_dtao_amm::tempo_boundary)."""
    _g = guard_v60_015_mevshield_batch(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_mevshield_to_batch_v60(netuid, block_number, exposed_stake_rao)

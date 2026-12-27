#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Cross-Pallet/Cross-VM Routers (DTAO_AMM_MULTIBLOCK_REPLAY)."""
from __future__ import annotations

from typing import Dict

from sinks.domain_h_dtao_replay_sinks import sink_multiblock_twap_sandwich_v60, sink_moving_alpha_to_taoflow_v60, sink_clmm_jit_mint_burn_v60, sink_overhang_drain_cascade_v60, sink_mevshield_to_batch_v60


def route_multiblock_twap_sandwich_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-011 (pallet_dtao_amm::add_stake_limit -> pallet_dtao_amm::twap_oracle -> pallet_dtao_amm::remove_stake_limit)."""
    return sink_multiblock_twap_sandwich_v60(netuid, block_number, exposed_stake_rao)

def route_moving_alpha_to_taoflow_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-012 (pallet_subtensor::subnet_moving_alpha -> pallet_dtao_amm::ema_oracle -> pallet_subtensor::tao_flow_emissions)."""
    return sink_moving_alpha_to_taoflow_v60(netuid, block_number, exposed_stake_rao)

def route_clmm_jit_mint_burn_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-013 (pallet_dtao_clmm::add_liquidity -> pallet_dtao_clmm::tick_swap -> pallet_dtao_clmm::remove_liquidity)."""
    return sink_clmm_jit_mint_burn_v60(netuid, block_number, exposed_stake_rao)

def route_overhang_drain_cascade_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-014 (pallet_subtensor::burn_alpha -> pallet_subtensor::recycle_alpha -> pallet_dtao_amm::remove_stake_limit)."""
    return sink_overhang_drain_cascade_v60(netuid, block_number, exposed_stake_rao)

def route_mevshield_to_batch_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-015 (pallet_mev_shield::submit_encrypted -> pallet_utility::batch_all -> pallet_dtao_amm::tempo_boundary)."""
    return sink_mevshield_to_batch_v60(netuid, block_number, exposed_stake_rao)

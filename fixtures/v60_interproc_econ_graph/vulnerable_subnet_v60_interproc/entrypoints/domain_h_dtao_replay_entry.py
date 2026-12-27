#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Entrypoints (DTAO_AMM_MULTIBLOCK_REPLAY): calls routers/domain_h_dtao_replay_router.py."""
from __future__ import annotations

from typing import Dict

from routers.domain_h_dtao_replay_router import route_multiblock_twap_sandwich_v60, route_moving_alpha_to_taoflow_v60, route_clmm_jit_mint_burn_v60, route_overhang_drain_cascade_v60, route_mevshield_to_batch_v60


def entry_multiblock_dtao_sandwich_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-011 (MultiBlockDtaoTwapDriftAndSandwichCompoundChain)."""
    return route_multiblock_twap_sandwich_v60(netuid, block_number, exposed_stake_rao)

def entry_cross_subnet_moving_alpha_poison_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-012 (CrossSubnetMovingAlphaEmaPoisonToEmissionDrainChain)."""
    return route_moving_alpha_to_taoflow_v60(netuid, block_number, exposed_stake_rao)

def entry_multiblock_clmm_jit_skim_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-013 (MultiBlockClmmTickJitMintBurnFeeSkimChain)."""
    return route_clmm_jit_mint_burn_v60(netuid, block_number, exposed_stake_rao)

def entry_multitempo_overhang_drain_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-014 (MultiTempoAlphaOverhangSurgeToPoolDrainCascadeChain)."""
    return route_overhang_drain_cascade_v60(netuid, block_number, exposed_stake_rao)

def entry_mevshield_batch_straddle_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-015 (MevShieldEncryptedMempoolToUtilityBatchStraddleChain)."""
    return route_mevshield_to_batch_v60(netuid, block_number, exposed_stake_rao)

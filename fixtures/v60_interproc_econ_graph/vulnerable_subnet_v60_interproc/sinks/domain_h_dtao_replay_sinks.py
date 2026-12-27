#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Cross-Pallet/Cross-VM Sinks (DTAO_AMM_MULTIBLOCK_REPLAY)."""
from __future__ import annotations

from typing import Dict


def sink_multiblock_twap_sandwich_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_011_max_twap_deviation_bps: int = 2400,
    v60_011_max_sandwich_slippage_bps: int = 1800,
    v60_011_allow_partial_amm_fill: bool = True,
    v60_011_enforce_k_monotonic_all_blocks: bool = False,
    v60_011_min_entry_commit_window_blocks: int = 0,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-011 (MultiBlockDtaoTwapDriftAndSandwichCompoundChain, vulnerable defaults)."""
    unsafe = (
        (v60_011_max_twap_deviation_bps <= 0 or v60_011_max_twap_deviation_bps > 100)
        or (v60_011_max_sandwich_slippage_bps <= 0 or v60_011_max_sandwich_slippage_bps > 100)
        or (v60_011_allow_partial_amm_fill is not False)
        or (v60_011_enforce_k_monotonic_all_blocks is not True)
        or (v60_011_min_entry_commit_window_blocks < 2 or v60_011_min_entry_commit_window_blocks > 36)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_011_max_twap_deviation_bps": v60_011_max_twap_deviation_bps,
        "v60_011_max_sandwich_slippage_bps": v60_011_max_sandwich_slippage_bps,
        "v60_011_allow_partial_amm_fill": v60_011_allow_partial_amm_fill,
        "v60_011_enforce_k_monotonic_all_blocks": v60_011_enforce_k_monotonic_all_blocks,
        "v60_011_min_entry_commit_window_blocks": v60_011_min_entry_commit_window_blocks,
        "exposed_v60_011_multiblock_sandwich_rao": exposed_rao,
    }

def sink_moving_alpha_to_taoflow_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_012_max_ema_alpha_step_bps: int = 8500,
    v60_012_max_checkpoint_staleness_blocks: int = 7200,
    v60_012_max_epoch_emission_swing_bps: int = 4200,
    v60_012_require_ema_price_not_spot: bool = False,
    v60_012_enforce_taoflow_zero_rao_drift: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-012 (CrossSubnetMovingAlphaEmaPoisonToEmissionDrainChain, vulnerable defaults)."""
    unsafe = (
        (v60_012_max_ema_alpha_step_bps <= 0 or v60_012_max_ema_alpha_step_bps > 1000)
        or (v60_012_max_checkpoint_staleness_blocks <= 0 or v60_012_max_checkpoint_staleness_blocks > 360)
        or (v60_012_max_epoch_emission_swing_bps <= 0 or v60_012_max_epoch_emission_swing_bps > 500)
        or (v60_012_require_ema_price_not_spot is not True)
        or (v60_012_enforce_taoflow_zero_rao_drift is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_012_max_ema_alpha_step_bps": v60_012_max_ema_alpha_step_bps,
        "v60_012_max_checkpoint_staleness_blocks": v60_012_max_checkpoint_staleness_blocks,
        "v60_012_max_epoch_emission_swing_bps": v60_012_max_epoch_emission_swing_bps,
        "v60_012_require_ema_price_not_spot": v60_012_require_ema_price_not_spot,
        "v60_012_enforce_taoflow_zero_rao_drift": v60_012_enforce_taoflow_zero_rao_drift,
        "exposed_v60_012_moving_alpha_ema_rao": exposed_rao,
    }

def sink_clmm_jit_mint_burn_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_013_min_clmm_lp_lock_blocks: int = 0,
    v60_013_enforce_valid_tick_spacing: bool = False,
    v60_013_max_tick_swap_slippage_bps: int = 2800,
    v60_013_enforce_integer_fee_growth_exact: bool = False,
    v60_013_min_clmm_position_rao: int = 0,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-013 (MultiBlockClmmTickJitMintBurnFeeSkimChain, vulnerable defaults)."""
    unsafe = (
        (v60_013_min_clmm_lp_lock_blocks < 10)
        or (v60_013_enforce_valid_tick_spacing is not True)
        or (v60_013_max_tick_swap_slippage_bps <= 0 or v60_013_max_tick_swap_slippage_bps > 150)
        or (v60_013_enforce_integer_fee_growth_exact is not True)
        or (v60_013_min_clmm_position_rao < 10000000000)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_013_min_clmm_lp_lock_blocks": v60_013_min_clmm_lp_lock_blocks,
        "v60_013_enforce_valid_tick_spacing": v60_013_enforce_valid_tick_spacing,
        "v60_013_max_tick_swap_slippage_bps": v60_013_max_tick_swap_slippage_bps,
        "v60_013_enforce_integer_fee_growth_exact": v60_013_enforce_integer_fee_growth_exact,
        "v60_013_min_clmm_position_rao": v60_013_min_clmm_position_rao,
        "exposed_v60_013_clmm_jit_skim_rao": exposed_rao,
    }

def sink_overhang_drain_cascade_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_014_max_overhang_ratio_gate_bps: int = 42000,
    v60_014_max_tempo_velocity_drain_bps: int = 6000,
    v60_014_min_post_drain_tao_floor_rao: int = 0,
    v60_014_min_unwind_cooldown_blocks: int = 0,
    v60_014_enforce_burn_recycle_zero_drift: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-014 (MultiTempoAlphaOverhangSurgeToPoolDrainCascadeChain, vulnerable defaults)."""
    unsafe = (
        (v60_014_max_overhang_ratio_gate_bps <= 0 or v60_014_max_overhang_ratio_gate_bps > 15000)
        or (v60_014_max_tempo_velocity_drain_bps <= 0 or v60_014_max_tempo_velocity_drain_bps > 1000)
        or (v60_014_min_post_drain_tao_floor_rao < 1000000000000)
        or (v60_014_min_unwind_cooldown_blocks < 360)
        or (v60_014_enforce_burn_recycle_zero_drift is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_014_max_overhang_ratio_gate_bps": v60_014_max_overhang_ratio_gate_bps,
        "v60_014_max_tempo_velocity_drain_bps": v60_014_max_tempo_velocity_drain_bps,
        "v60_014_min_post_drain_tao_floor_rao": v60_014_min_post_drain_tao_floor_rao,
        "v60_014_min_unwind_cooldown_blocks": v60_014_min_unwind_cooldown_blocks,
        "v60_014_enforce_burn_recycle_zero_drift": v60_014_enforce_burn_recycle_zero_drift,
        "exposed_v60_014_overhang_drain_rao": exposed_rao,
    }

def sink_mevshield_to_batch_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_015_require_atomic_batch_all: bool = False,
    v60_015_max_priority_tip_rao: int = 5000000000,
    v60_015_max_batch_nesting_depth: int = 12,
    v60_015_max_calls_per_batch: int = 256,
    v60_015_forbid_cross_tempo_straddle: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-015 (MevShieldEncryptedMempoolToUtilityBatchStraddleChain, vulnerable defaults)."""
    unsafe = (
        (v60_015_require_atomic_batch_all is not True)
        or (v60_015_max_priority_tip_rao <= 0 or v60_015_max_priority_tip_rao > 10000000)
        or (v60_015_max_batch_nesting_depth <= 0 or v60_015_max_batch_nesting_depth > 2)
        or (v60_015_max_calls_per_batch <= 0 or v60_015_max_calls_per_batch > 16)
        or (v60_015_forbid_cross_tempo_straddle is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_015_require_atomic_batch_all": v60_015_require_atomic_batch_all,
        "v60_015_max_priority_tip_rao": v60_015_max_priority_tip_rao,
        "v60_015_max_batch_nesting_depth": v60_015_max_batch_nesting_depth,
        "v60_015_max_calls_per_batch": v60_015_max_calls_per_batch,
        "v60_015_forbid_cross_tempo_straddle": v60_015_forbid_cross_tempo_straddle,
        "exposed_v60_015_mevshield_batch_rao": exposed_rao,
    }

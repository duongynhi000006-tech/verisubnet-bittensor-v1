#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Cross-Pallet/Cross-VM Sinks (CROSS_PALLET_STAKING_GRAPH)."""
from __future__ import annotations

from typing import Dict


def sink_move_to_coldkey_swap_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_001_freeze_stake_during_coldkey_swap: bool = False,
    v60_001_enforce_dual_pool_k_across_hops: bool = False,
    v60_001_min_coldkey_swap_barrier_blocks: int = 120,
    v60_001_min_multisig_quorum_signers: int = 1,
    v60_001_enforce_cross_hop_zero_rao_drift: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-001 (CrossPalletMoveStakeToSwapColdkeyRaceChain, vulnerable defaults)."""
    unsafe = (
        (v60_001_freeze_stake_during_coldkey_swap is not True)
        or (v60_001_enforce_dual_pool_k_across_hops is not True)
        or (v60_001_min_coldkey_swap_barrier_blocks < 36000)
        or (v60_001_min_multisig_quorum_signers < 2 or v60_001_min_multisig_quorum_signers > 9)
        or (v60_001_enforce_cross_hop_zero_rao_drift is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_001_freeze_stake_during_coldkey_swap": v60_001_freeze_stake_during_coldkey_swap,
        "v60_001_enforce_dual_pool_k_across_hops": v60_001_enforce_dual_pool_k_across_hops,
        "v60_001_min_coldkey_swap_barrier_blocks": v60_001_min_coldkey_swap_barrier_blocks,
        "v60_001_min_multisig_quorum_signers": v60_001_min_multisig_quorum_signers,
        "v60_001_enforce_cross_hop_zero_rao_drift": v60_001_enforce_cross_hop_zero_rao_drift,
        "exposed_v60_001_move_coldkey_race_rao": exposed_rao,
    }

def sink_multihop_stake_swap_loop_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_002_max_cumulative_hop_slippage_bps: int = 3200,
    v60_002_enforce_monotonic_k_every_hop: bool = False,
    v60_002_min_roundtrip_cooldown_tempos: int = 0,
    v60_002_allow_partial_multihop_fill: bool = True,
    v60_002_min_pool_solvency_floor_tao_rao: int = 0,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-002 (MultiHopAddRemoveSwapStakeArbitrageLoopChain, vulnerable defaults)."""
    unsafe = (
        (v60_002_max_cumulative_hop_slippage_bps <= 0 or v60_002_max_cumulative_hop_slippage_bps > 150)
        or (v60_002_enforce_monotonic_k_every_hop is not True)
        or (v60_002_min_roundtrip_cooldown_tempos < 2 or v60_002_min_roundtrip_cooldown_tempos > 100)
        or (v60_002_allow_partial_multihop_fill is not False)
        or (v60_002_min_pool_solvency_floor_tao_rao < 1000000000000)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_002_max_cumulative_hop_slippage_bps": v60_002_max_cumulative_hop_slippage_bps,
        "v60_002_enforce_monotonic_k_every_hop": v60_002_enforce_monotonic_k_every_hop,
        "v60_002_min_roundtrip_cooldown_tempos": v60_002_min_roundtrip_cooldown_tempos,
        "v60_002_allow_partial_multihop_fill": v60_002_allow_partial_multihop_fill,
        "v60_002_min_pool_solvency_floor_tao_rao": v60_002_min_pool_solvency_floor_tao_rao,
        "exposed_v60_002_multihop_arb_loop_rao": exposed_rao,
    }

def sink_proxy_announce_unstake_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_003_forbid_proxy_type_any_on_stake: bool = False,
    v60_003_min_proxy_challenge_delay_blocks: int = 0,
    v60_003_max_tempo_unstake_drain_bps: int = 9500,
    v60_003_enforce_exact_call_hash_binding: bool = False,
    v60_003_require_coldkey_revoke_circuit: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-003 (CrossPalletProxyAnnounceToUnstakeAllDrainChain, vulnerable defaults)."""
    unsafe = (
        (v60_003_forbid_proxy_type_any_on_stake is not True)
        or (v60_003_min_proxy_challenge_delay_blocks < 360)
        or (v60_003_max_tempo_unstake_drain_bps <= 0 or v60_003_max_tempo_unstake_drain_bps > 1000)
        or (v60_003_enforce_exact_call_hash_binding is not True)
        or (v60_003_require_coldkey_revoke_circuit is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_003_forbid_proxy_type_any_on_stake": v60_003_forbid_proxy_type_any_on_stake,
        "v60_003_min_proxy_challenge_delay_blocks": v60_003_min_proxy_challenge_delay_blocks,
        "v60_003_max_tempo_unstake_drain_bps": v60_003_max_tempo_unstake_drain_bps,
        "v60_003_enforce_exact_call_hash_binding": v60_003_enforce_exact_call_hash_binding,
        "v60_003_require_coldkey_revoke_circuit": v60_003_require_coldkey_revoke_circuit,
        "exposed_v60_003_proxy_unstake_drain_rao": exposed_rao,
    }

def sink_multiblock_autostake_recycle_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_004_enforce_multiblock_ceil_fee_rao: bool = False,
    v60_004_min_autostake_dust_floor_rao: int = 1,
    v60_004_max_recycle_splits_per_block: int = 128,
    v60_004_min_protocol_fee_floor_bps: int = 0,
    v60_004_verify_multiblock_fee_conservation: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-004 (MultiBlockAutoStakeRecyclingFeeEvasionChain, vulnerable defaults)."""
    unsafe = (
        (v60_004_enforce_multiblock_ceil_fee_rao is not True)
        or (v60_004_min_autostake_dust_floor_rao < 1000000)
        or (v60_004_max_recycle_splits_per_block <= 0 or v60_004_max_recycle_splits_per_block > 5)
        or (v60_004_min_protocol_fee_floor_bps < 5 or v60_004_min_protocol_fee_floor_bps > 100)
        or (v60_004_verify_multiblock_fee_conservation is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_004_enforce_multiblock_ceil_fee_rao": v60_004_enforce_multiblock_ceil_fee_rao,
        "v60_004_min_autostake_dust_floor_rao": v60_004_min_autostake_dust_floor_rao,
        "v60_004_max_recycle_splits_per_block": v60_004_max_recycle_splits_per_block,
        "v60_004_min_protocol_fee_floor_bps": v60_004_min_protocol_fee_floor_bps,
        "v60_004_verify_multiblock_fee_conservation": v60_004_verify_multiblock_fee_conservation,
        "exposed_v60_004_autostake_fee_evasion_rao": exposed_rao,
    }

def sink_root_claim_to_recycle_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_005_max_root_tao_weight_bps: int = 6500,
    v60_005_min_claim_type_timelock_blocks: int = 0,
    v60_005_max_single_subnet_emission_bps: int = 7500,
    v60_005_require_root_coldkey_origin_sig: bool = False,
    v60_005_enforce_root_dividend_zero_drift: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-005 (RootRegisterToAlphaClaimTypeSiphonChain, vulnerable defaults)."""
    unsafe = (
        (v60_005_max_root_tao_weight_bps <= 0 or v60_005_max_root_tao_weight_bps > 1800)
        or (v60_005_min_claim_type_timelock_blocks < 7200)
        or (v60_005_max_single_subnet_emission_bps <= 0 or v60_005_max_single_subnet_emission_bps > 2500)
        or (v60_005_require_root_coldkey_origin_sig is not True)
        or (v60_005_enforce_root_dividend_zero_drift is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_005_max_root_tao_weight_bps": v60_005_max_root_tao_weight_bps,
        "v60_005_min_claim_type_timelock_blocks": v60_005_min_claim_type_timelock_blocks,
        "v60_005_max_single_subnet_emission_bps": v60_005_max_single_subnet_emission_bps,
        "v60_005_require_root_coldkey_origin_sig": v60_005_require_root_coldkey_origin_sig,
        "v60_005_enforce_root_dividend_zero_drift": v60_005_enforce_root_dividend_zero_drift,
        "exposed_v60_005_root_claim_siphon_rao": exposed_rao,
    }

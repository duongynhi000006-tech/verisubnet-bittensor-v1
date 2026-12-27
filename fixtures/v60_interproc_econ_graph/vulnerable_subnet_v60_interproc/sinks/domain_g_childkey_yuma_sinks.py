#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Cross-Pallet/Cross-VM Sinks (CHILDKEY_YUMA_INTERPROC_GRAPH)."""
from __future__ import annotations

from typing import Dict


def sink_childkey_dag_cascade_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_006_enforce_childkey_dfs_acyclic: bool = False,
    v60_006_max_childkey_hop_depth: int = 16,
    v60_006_max_compounded_take_bps: int = 5400,
    v60_006_min_childkey_cooldown_blocks: int = 0,
    v60_006_enforce_u16_proportion_sum_exact: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-006 (MultiHopChildkeyTakeCascadeAndCycleEscalationChain, vulnerable defaults)."""
    unsafe = (
        (v60_006_enforce_childkey_dfs_acyclic is not True)
        or (v60_006_max_childkey_hop_depth <= 0 or v60_006_max_childkey_hop_depth > 3)
        or (v60_006_max_compounded_take_bps <= 0 or v60_006_max_compounded_take_bps > 1800)
        or (v60_006_min_childkey_cooldown_blocks < 7200)
        or (v60_006_enforce_u16_proportion_sum_exact is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_006_enforce_childkey_dfs_acyclic": v60_006_enforce_childkey_dfs_acyclic,
        "v60_006_max_childkey_hop_depth": v60_006_max_childkey_hop_depth,
        "v60_006_max_compounded_take_bps": v60_006_max_compounded_take_bps,
        "v60_006_min_childkey_cooldown_blocks": v60_006_min_childkey_cooldown_blocks,
        "v60_006_enforce_u16_proportion_sum_exact": v60_006_enforce_u16_proportion_sum_exact,
        "exposed_v60_006_childkey_cascade_rao": exposed_rao,
    }

def sink_hotkey_swap_to_yuma_bond_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_007_flush_pending_weights_on_swap: bool = False,
    v60_007_reset_unbonded_ema_on_swap: bool = False,
    v60_007_min_swap_epoch_barrier_tempos: int = 0,
    v60_007_require_dest_hotkey_ownership_sig: bool = False,
    v60_007_freeze_delegation_across_swap: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-007 (CrossTempoHotkeySwapToYumaBondHijackChain, vulnerable defaults)."""
    unsafe = (
        (v60_007_flush_pending_weights_on_swap is not True)
        or (v60_007_reset_unbonded_ema_on_swap is not True)
        or (v60_007_min_swap_epoch_barrier_tempos < 2 or v60_007_min_swap_epoch_barrier_tempos > 64)
        or (v60_007_require_dest_hotkey_ownership_sig is not True)
        or (v60_007_freeze_delegation_across_swap is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_007_flush_pending_weights_on_swap": v60_007_flush_pending_weights_on_swap,
        "v60_007_reset_unbonded_ema_on_swap": v60_007_reset_unbonded_ema_on_swap,
        "v60_007_min_swap_epoch_barrier_tempos": v60_007_min_swap_epoch_barrier_tempos,
        "v60_007_require_dest_hotkey_ownership_sig": v60_007_require_dest_hotkey_ownership_sig,
        "v60_007_freeze_delegation_across_swap": v60_007_freeze_delegation_across_swap,
        "exposed_v60_007_hotkey_swap_bond_rao": exposed_rao,
    }

def sink_crv3_batch_to_liquid_alpha_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_008_bind_mecid_salt_domain_sep: bool = False,
    v60_008_verify_drand_bls_beacon_sig: bool = False,
    v60_008_max_lagged_copy_cosine_bps: int = 9950,
    v60_008_max_liquid_alpha_high_u16: int = 65535,
    v60_008_min_liquid_alpha_warmup_tempos: int = 0,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-008 (CrossMechanismCrv3BatchToLiquidAlphaCollusionChain, vulnerable defaults)."""
    unsafe = (
        (v60_008_bind_mecid_salt_domain_sep is not True)
        or (v60_008_verify_drand_bls_beacon_sig is not True)
        or (v60_008_max_lagged_copy_cosine_bps <= 0 or v60_008_max_lagged_copy_cosine_bps > 9200)
        or (v60_008_max_liquid_alpha_high_u16 <= 0 or v60_008_max_liquid_alpha_high_u16 > 58982)
        or (v60_008_min_liquid_alpha_warmup_tempos < 4 or v60_008_min_liquid_alpha_warmup_tempos > 64)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_008_bind_mecid_salt_domain_sep": v60_008_bind_mecid_salt_domain_sep,
        "v60_008_verify_drand_bls_beacon_sig": v60_008_verify_drand_bls_beacon_sig,
        "v60_008_max_lagged_copy_cosine_bps": v60_008_max_lagged_copy_cosine_bps,
        "v60_008_max_liquid_alpha_high_u16": v60_008_max_liquid_alpha_high_u16,
        "v60_008_min_liquid_alpha_warmup_tempos": v60_008_min_liquid_alpha_warmup_tempos,
        "exposed_v60_008_crv3_collusion_rao": exposed_rao,
    }

def sink_min_weights_to_bonds_reset_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_009_min_allowed_weight_targets: int = 1,
    v60_009_min_bonds_reset_notice_blocks: int = 0,
    v60_009_min_yuma_kappa_u16: int = 32767,
    v60_009_max_single_uid_weight_bps: int = 10000,
    v60_009_enforce_median_cj_clipping: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-009 (MultiBlockYumaMinMaxWeightsAndBondsResetCaptureChain, vulnerable defaults)."""
    unsafe = (
        (v60_009_min_allowed_weight_targets < 4)
        or (v60_009_min_bonds_reset_notice_blocks < 7200)
        or (v60_009_min_yuma_kappa_u16 < 32768 or v60_009_min_yuma_kappa_u16 > 65535)
        or (v60_009_max_single_uid_weight_bps <= 0 or v60_009_max_single_uid_weight_bps > 3500)
        or (v60_009_enforce_median_cj_clipping is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_009_min_allowed_weight_targets": v60_009_min_allowed_weight_targets,
        "v60_009_min_bonds_reset_notice_blocks": v60_009_min_bonds_reset_notice_blocks,
        "v60_009_min_yuma_kappa_u16": v60_009_min_yuma_kappa_u16,
        "v60_009_max_single_uid_weight_bps": v60_009_max_single_uid_weight_bps,
        "v60_009_enforce_median_cj_clipping": v60_009_enforce_median_cj_clipping,
        "exposed_v60_009_yuma_bonds_reset_rao": exposed_rao,
    }

def sink_vpermit_to_dividend_payout_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_010_reject_non_finite_scores: bool = False,
    v60_010_deterministic_top64_tiebreak: bool = False,
    v60_010_min_vpermit_alpha_stake_rao: int = 0,
    v60_010_enforce_u16_exact_65535_sum: bool = False,
    v60_010_enforce_divmod_zero_rao_drift: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-010 (MultiValidatorU16DividendDustAndVpermitTieBreakSiphonChain, vulnerable defaults)."""
    unsafe = (
        (v60_010_reject_non_finite_scores is not True)
        or (v60_010_deterministic_top64_tiebreak is not True)
        or (v60_010_min_vpermit_alpha_stake_rao < 1000000000000)
        or (v60_010_enforce_u16_exact_65535_sum is not True)
        or (v60_010_enforce_divmod_zero_rao_drift is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_010_reject_non_finite_scores": v60_010_reject_non_finite_scores,
        "v60_010_deterministic_top64_tiebreak": v60_010_deterministic_top64_tiebreak,
        "v60_010_min_vpermit_alpha_stake_rao": v60_010_min_vpermit_alpha_stake_rao,
        "v60_010_enforce_u16_exact_65535_sum": v60_010_enforce_u16_exact_65535_sum,
        "v60_010_enforce_divmod_zero_rao_drift": v60_010_enforce_divmod_zero_rao_drift,
        "exposed_v60_010_vpermit_dividend_rao": exposed_rao,
    }

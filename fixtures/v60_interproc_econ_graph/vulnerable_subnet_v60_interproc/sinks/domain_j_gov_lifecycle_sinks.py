#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Cross-Pallet/Cross-VM Sinks (GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH)."""
from __future__ import annotations

from typing import Dict


def sink_freeze_to_dissolve_escrow_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_021_min_admin_freeze_window_blocks: int = 0,
    v60_021_lock_crowdloan_beneficiary_immut: bool = False,
    v60_021_enforce_prorata_zero_rao_refund: bool = False,
    v60_021_min_crowdloan_deposit_rao: int = 0,
    v60_021_block_dissolve_with_open_escrow: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-021 (AdminFreezeWindowBypassToDissolveNetworkEscrowChain, vulnerable defaults)."""
    unsafe = (
        (v60_021_min_admin_freeze_window_blocks < 7200)
        or (v60_021_lock_crowdloan_beneficiary_immut is not True)
        or (v60_021_enforce_prorata_zero_rao_refund is not True)
        or (v60_021_min_crowdloan_deposit_rao < 100000000)
        or (v60_021_block_dissolve_with_open_escrow is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_021_min_admin_freeze_window_blocks": v60_021_min_admin_freeze_window_blocks,
        "v60_021_lock_crowdloan_beneficiary_immut": v60_021_lock_crowdloan_beneficiary_immut,
        "v60_021_enforce_prorata_zero_rao_refund": v60_021_enforce_prorata_zero_rao_refund,
        "v60_021_min_crowdloan_deposit_rao": v60_021_min_crowdloan_deposit_rao,
        "v60_021_block_dissolve_with_open_escrow": v60_021_block_dissolve_with_open_escrow,
        "exposed_v60_021_freeze_dissolve_rao": exposed_rao,
    }

def sink_reg_burst_to_prune_uid_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_022_min_recycle_burn_floor_rao: int = 0,
    v60_022_max_regs_per_adj_interval: int = 64,
    v60_022_min_neuron_immunity_blocks: int = 100,
    v60_022_enforce_burn_difficulty_adj: bool = False,
    v60_022_enforce_strict_lowest_prune_order: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-022 (PowBurnedRegisterSpamToImmunityEvictionSqueezeChain, vulnerable defaults)."""
    unsafe = (
        (v60_022_min_recycle_burn_floor_rao < 100000000)
        or (v60_022_max_regs_per_adj_interval <= 0 or v60_022_max_regs_per_adj_interval > 3)
        or (v60_022_min_neuron_immunity_blocks < 5000)
        or (v60_022_enforce_burn_difficulty_adj is not True)
        or (v60_022_enforce_strict_lowest_prune_order is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_022_min_recycle_burn_floor_rao": v60_022_min_recycle_burn_floor_rao,
        "v60_022_max_regs_per_adj_interval": v60_022_max_regs_per_adj_interval,
        "v60_022_min_neuron_immunity_blocks": v60_022_min_neuron_immunity_blocks,
        "v60_022_enforce_burn_difficulty_adj": v60_022_enforce_burn_difficulty_adj,
        "v60_022_enforce_strict_lowest_prune_order": v60_022_enforce_strict_lowest_prune_order,
        "exposed_v60_022_reg_immunity_squeeze_rao": exposed_rao,
    }

def sink_axon_ssrf_to_epistula_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_023_require_global_non_ssrf_ip: bool = False,
    v60_023_min_unprivileged_endpoint_port: int = 80,
    v60_023_max_epistula_drift_ms: int = 120000,
    v60_023_require_epistula_sig_and_nonce: bool = False,
    v60_023_max_dendrite_stream_bytes: int = 67108864,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-023 (AxonPrometheusSsrfToEpistulaDendriteReplayChain, vulnerable defaults)."""
    unsafe = (
        (v60_023_require_global_non_ssrf_ip is not True)
        or (v60_023_min_unprivileged_endpoint_port < 1024 or v60_023_min_unprivileged_endpoint_port > 65535)
        or (v60_023_max_epistula_drift_ms <= 0 or v60_023_max_epistula_drift_ms > 8000)
        or (v60_023_require_epistula_sig_and_nonce is not True)
        or (v60_023_max_dendrite_stream_bytes <= 0 or v60_023_max_dendrite_stream_bytes > 4194304)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_023_require_global_non_ssrf_ip": v60_023_require_global_non_ssrf_ip,
        "v60_023_min_unprivileged_endpoint_port": v60_023_min_unprivileged_endpoint_port,
        "v60_023_max_epistula_drift_ms": v60_023_max_epistula_drift_ms,
        "v60_023_require_epistula_sig_and_nonce": v60_023_require_epistula_sig_and_nonce,
        "v60_023_max_dendrite_stream_bytes": v60_023_max_dendrite_stream_bytes,
        "exposed_v60_023_axon_epistula_rao": exposed_rao,
    }

def sink_safemode_to_drand_queue_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_024_allowlist_crv3_reveals_in_pause: bool = False,
    v60_024_max_safemode_pause_blocks: int = 14400,
    v60_024_max_drand_backlog_depth: int = 2048,
    v60_024_detect_drand_round_gap_stall: bool = False,
    v60_024_unrevealed_withhold_slash_bps: int = 0,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-024 (SafeModeTxPauseToDrandBacklogWithholdingChain, vulnerable defaults)."""
    unsafe = (
        (v60_024_allowlist_crv3_reveals_in_pause is not True)
        or (v60_024_max_safemode_pause_blocks <= 0 or v60_024_max_safemode_pause_blocks > 720)
        or (v60_024_max_drand_backlog_depth <= 0 or v60_024_max_drand_backlog_depth > 64)
        or (v60_024_detect_drand_round_gap_stall is not True)
        or (v60_024_unrevealed_withhold_slash_bps < 500 or v60_024_unrevealed_withhold_slash_bps > 2500)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_024_allowlist_crv3_reveals_in_pause": v60_024_allowlist_crv3_reveals_in_pause,
        "v60_024_max_safemode_pause_blocks": v60_024_max_safemode_pause_blocks,
        "v60_024_max_drand_backlog_depth": v60_024_max_drand_backlog_depth,
        "v60_024_detect_drand_round_gap_stall": v60_024_detect_drand_round_gap_stall,
        "v60_024_unrevealed_withhold_slash_bps": v60_024_unrevealed_withhold_slash_bps,
        "exposed_v60_024_safemode_drand_rao": exposed_rao,
    }

def sink_senate_to_ownercut_startcall_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_025_min_senate_quorum_bps: int = 2500,
    v60_025_require_triumvirate_veto_cosign: bool = False,
    v60_025_max_subnet_owner_cut_bps: int = 6000,
    v60_025_min_proposal_review_blocks: int = 0,
    v60_025_sync_ownercut_at_tempo_boundary: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-025 (SenateVetoBypassToOwnerCutAndStartCallHijackChain, vulnerable defaults)."""
    unsafe = (
        (v60_025_min_senate_quorum_bps < 6667 or v60_025_min_senate_quorum_bps > 10000)
        or (v60_025_require_triumvirate_veto_cosign is not True)
        or (v60_025_max_subnet_owner_cut_bps <= 0 or v60_025_max_subnet_owner_cut_bps > 1800)
        or (v60_025_min_proposal_review_blocks < 1440)
        or (v60_025_sync_ownercut_at_tempo_boundary is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_025_min_senate_quorum_bps": v60_025_min_senate_quorum_bps,
        "v60_025_require_triumvirate_veto_cosign": v60_025_require_triumvirate_veto_cosign,
        "v60_025_max_subnet_owner_cut_bps": v60_025_max_subnet_owner_cut_bps,
        "v60_025_min_proposal_review_blocks": v60_025_min_proposal_review_blocks,
        "v60_025_sync_ownercut_at_tempo_boundary": v60_025_sync_ownercut_at_tempo_boundary,
        "exposed_v60_025_senate_ownercut_rao": exposed_rao,
    }

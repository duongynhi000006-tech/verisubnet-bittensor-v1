#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Entrypoints (GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH): calls routers/domain_j_gov_lifecycle_router.py."""
from __future__ import annotations

from typing import Dict

from routers.domain_j_gov_lifecycle_router import route_freeze_to_dissolve_escrow_v60, route_reg_burst_to_prune_uid_v60, route_axon_ssrf_to_epistula_v60, route_safemode_to_drand_queue_v60, route_senate_to_ownercut_startcall_v60


def entry_freeze_dissolve_crowdloan_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-021 (AdminFreezeWindowBypassToDissolveNetworkEscrowChain)."""
    return route_freeze_to_dissolve_escrow_v60(netuid, block_number, exposed_stake_rao)

def entry_pow_burned_immunity_squeeze_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-022 (PowBurnedRegisterSpamToImmunityEvictionSqueezeChain)."""
    return route_reg_burst_to_prune_uid_v60(netuid, block_number, exposed_stake_rao)

def entry_axon_prometheus_epistula_chain_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-023 (AxonPrometheusSsrfToEpistulaDendriteReplayChain)."""
    return route_axon_ssrf_to_epistula_v60(netuid, block_number, exposed_stake_rao)

def entry_safemode_drand_withhold_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-024 (SafeModeTxPauseToDrandBacklogWithholdingChain)."""
    return route_safemode_to_drand_queue_v60(netuid, block_number, exposed_stake_rao)

def entry_senate_veto_ownercut_hijack_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-025 (SenateVetoBypassToOwnerCutAndStartCallHijackChain)."""
    return route_senate_to_ownercut_startcall_v60(netuid, block_number, exposed_stake_rao)

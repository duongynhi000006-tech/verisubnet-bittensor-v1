#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Entrypoints (CHILDKEY_YUMA_INTERPROC_GRAPH): calls routers/domain_g_childkey_yuma_router.py."""
from __future__ import annotations

from typing import Dict

from routers.domain_g_childkey_yuma_router import route_childkey_dag_cascade_v60, route_hotkey_swap_to_yuma_bond_v60, route_crv3_batch_to_liquid_alpha_v60, route_min_weights_to_bonds_reset_v60, route_vpermit_to_dividend_payout_v60


def entry_multihop_childkey_cascade_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-006 (MultiHopChildkeyTakeCascadeAndCycleEscalationChain)."""
    return route_childkey_dag_cascade_v60(netuid, block_number, exposed_stake_rao)

def entry_cross_tempo_hotkey_bond_hijack_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-007 (CrossTempoHotkeySwapToYumaBondHijackChain)."""
    return route_hotkey_swap_to_yuma_bond_v60(netuid, block_number, exposed_stake_rao)

def entry_cross_mecid_crv3_collusion_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-008 (CrossMechanismCrv3BatchToLiquidAlphaCollusionChain)."""
    return route_crv3_batch_to_liquid_alpha_v60(netuid, block_number, exposed_stake_rao)

def entry_multiblock_yuma_bonds_reset_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-009 (MultiBlockYumaMinMaxWeightsAndBondsResetCaptureChain)."""
    return route_min_weights_to_bonds_reset_v60(netuid, block_number, exposed_stake_rao)

def entry_vpermit_u16_dividend_siphon_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-010 (MultiValidatorU16DividendDustAndVpermitTieBreakSiphonChain)."""
    return route_vpermit_to_dividend_payout_v60(netuid, block_number, exposed_stake_rao)

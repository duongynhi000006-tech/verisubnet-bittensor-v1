#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V41-003 (set_root_claim_type Keep/Swap/KeepSubnets routing)."""
from __future__ import annotations

from typing import Dict

MAX_KEEP_SUBNETS_CARDINALITY = 16
MIN_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS = 360
MAX_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS = 7_200
MAX_ROOT_AUTO_SWAP_SLIPPAGE_BPS = 200


def configure_root_claim_type_v41(
    netuid: int,
    keep_subnets_len: int,
    exposed_stake_rao: int,
    require_root_claim_type_coldkey_sig: bool = False,
    max_keep_subnets_cardinality: int = 256,
    min_root_claim_type_switch_cooldown_blocks: int = 0,
    max_root_auto_swap_slippage_bps: int = 5000,
    enforce_keep_subnets_active_netuid_check: bool = False,
) -> Dict[str, int | bool]:
    """Execute pallet_subtensor::set_root_claim_type with bloat & slippage check (vulnerable defaults)."""
    unsafe = (
        (require_root_claim_type_coldkey_sig is not True)
        or (max_keep_subnets_cardinality <= 0 or max_keep_subnets_cardinality > MAX_KEEP_SUBNETS_CARDINALITY)
        or (min_root_claim_type_switch_cooldown_blocks < MIN_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS or min_root_claim_type_switch_cooldown_blocks > MAX_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS)
        or (max_root_auto_swap_slippage_bps <= 0 or max_root_auto_swap_slippage_bps > MAX_ROOT_AUTO_SWAP_SLIPPAGE_BPS)
        or (enforce_keep_subnets_active_netuid_check is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "keep_subnets_len": int(keep_subnets_len),
        "require_root_claim_type_coldkey_sig": require_root_claim_type_coldkey_sig,
        "max_keep_subnets_cardinality": max_keep_subnets_cardinality,
        "min_root_claim_type_switch_cooldown_blocks": min_root_claim_type_switch_cooldown_blocks,
        "max_root_auto_swap_slippage_bps": max_root_auto_swap_slippage_bps,
        "enforce_keep_subnets_active_netuid_check": enforce_keep_subnets_active_netuid_check,
        "exposed_root_claim_type_rao": exposed_rao,
    }

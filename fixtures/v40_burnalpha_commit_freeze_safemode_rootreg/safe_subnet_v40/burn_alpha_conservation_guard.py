#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V40-001 (burn_alpha deflation burn & conservation)."""
from __future__ import annotations

from typing import Dict

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
MAX_SINGLE_BURN_ALPHA_SHARE_BPS = 500
MIN_BURN_ALPHA_AMOUNT_RAO = 100_000_000
MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO = 100_000_000_000


def execute_burn_alpha_deflation(
    netuid: int,
    alpha_out_before_rao: int,
    burn_amount_rao: int,
    require_burn_alpha_owner_origin_sig: bool = True,
    max_single_burn_alpha_share_bps: int = 500,
    min_burn_alpha_amount_rao: int = 100000000,
    min_post_burn_alpha_out_floor_rao: int = 100000000000,
    enforce_burn_alpha_supply_conservation_rao: bool = True,
) -> Dict[str, int | bool]:
    """Execute pallet_subtensor::burn_alpha with supply conservation check (hardened defaults)."""
    alpha_out_after_rao = max(0, alpha_out_before_rao - burn_amount_rao)
    reconciled_burn_rao = alpha_out_before_rao - alpha_out_after_rao
    drift_rao = abs(reconciled_burn_rao - burn_amount_rao) if enforce_burn_alpha_supply_conservation_rao else max(1, burn_amount_rao // 10_000)
    unsafe = (
        (require_burn_alpha_owner_origin_sig is not True)
        or (max_single_burn_alpha_share_bps <= 0 or max_single_burn_alpha_share_bps > MAX_SINGLE_BURN_ALPHA_SHARE_BPS)
        or (min_burn_alpha_amount_rao < MIN_BURN_ALPHA_AMOUNT_RAO)
        or (min_post_burn_alpha_out_floor_rao < MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO)
        or (enforce_burn_alpha_supply_conservation_rao is not True)
    )
    exposed_rao = (burn_amount_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "alpha_out_before_rao": int(alpha_out_before_rao),
        "alpha_out_after_rao": int(alpha_out_after_rao),
        "burn_amount_rao": int(burn_amount_rao),
        "conservation_drift_rao": int(drift_rao),
        "require_burn_alpha_owner_origin_sig": require_burn_alpha_owner_origin_sig,
        "max_single_burn_alpha_share_bps": max_single_burn_alpha_share_bps,
        "min_burn_alpha_amount_rao": min_burn_alpha_amount_rao,
        "min_post_burn_alpha_out_floor_rao": min_post_burn_alpha_out_floor_rao,
        "enforce_burn_alpha_supply_conservation_rao": enforce_burn_alpha_supply_conservation_rao,
        "exposed_burn_alpha_rao": exposed_rao,
    }

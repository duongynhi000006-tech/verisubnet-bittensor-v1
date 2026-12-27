#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V38-001 (transfer_stake & swap_stake)."""
from __future__ import annotations

from typing import Dict

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000


def execute_transfer_and_swap_stake(
    src_netuid: int,
    dst_netuid: int,
    stake_delta_rao: int,
    dst_tao_pool_rao: int = 80_000 * RAO_PER_TAO,
    dst_alpha_out_rao: int = 4_000_000 * RAO_PER_TAO,
    require_transfer_stake_origin_coldkey_sig: bool = True,
    enforce_swap_stake_slippage_limit_bps: bool = True,
    max_swap_stake_slippage_bps: int = 300,
    min_swap_stake_output_floor_rao: int = 100000000,
    enforce_cross_subnet_stake_conservation: bool = True,
) -> Dict[str, int | bool]:
    """Execute cross-coldkey transfer_stake and cross-subnet swap_stake (hardened defaults)."""
    denom = dst_tao_pool_rao + stake_delta_rao
    quoted_out_rao = (stake_delta_rao * dst_alpha_out_rao) // denom if denom > 0 else 0
    if not enforce_cross_subnet_stake_conservation:
        conservation_drift_rao = max(1, stake_delta_rao // 1000)
    else:
        conservation_drift_rao = 0

    unsafe = (
        (require_transfer_stake_origin_coldkey_sig is not True)
        or (enforce_swap_stake_slippage_limit_bps is not True)
        or (max_swap_stake_slippage_bps <= 0 or max_swap_stake_slippage_bps > 300)
        or (min_swap_stake_output_floor_rao < 100_000_000)
        or (enforce_cross_subnet_stake_conservation is not True)
    )
    exposed_rao = (stake_delta_rao * 3) // 10 if unsafe else 0
    return {
        "src_netuid": int(src_netuid),
        "dst_netuid": int(dst_netuid),
        "quoted_out_rao": quoted_out_rao,
        "conservation_drift_rao": conservation_drift_rao,
        "require_transfer_stake_origin_coldkey_sig": require_transfer_stake_origin_coldkey_sig,
        "enforce_swap_stake_slippage_limit_bps": enforce_swap_stake_slippage_limit_bps,
        "max_swap_stake_slippage_bps": max_swap_stake_slippage_bps,
        "min_swap_stake_output_floor_rao": min_swap_stake_output_floor_rao,
        "enforce_cross_subnet_stake_conservation": enforce_cross_subnet_stake_conservation,
        "exposed_xstake_slippage_rao": exposed_rao,
    }

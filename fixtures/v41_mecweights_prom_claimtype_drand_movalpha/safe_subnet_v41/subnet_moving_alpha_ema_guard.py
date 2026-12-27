#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V41-005 (sudo_set_subnet_moving_alpha & set_stake_limit)."""
from __future__ import annotations

from typing import Dict

BPS_DENOMINATOR = 10_000
MIN_SUBNET_MOVING_ALPHA_BPS = 50
MAX_SUBNET_MOVING_ALPHA_BPS = 500
MIN_MOVING_ALPHA_COOLDOWN_BLOCKS = 720
MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO = 10_000_000_000


def update_subnet_moving_alpha_v41(
    netuid: int,
    prev_ema_rao: int,
    spot_price_rao: int,
    require_moving_alpha_governance_sig: bool = True,
    max_subnet_moving_alpha_bps: int = 500,
    min_subnet_moving_alpha_bps: int = 50,
    min_moving_alpha_update_cooldown_blocks: int = 720,
    enforce_stake_limit_slippage_floor_rao: int = 10000000000,
) -> Dict[str, int | bool]:
    """Execute sudo_set_subnet_moving_alpha with EMA bounds & stake-limit check (hardened defaults)."""
    eff_alpha = max(0, min(BPS_DENOMINATOR, max_subnet_moving_alpha_bps))
    num = prev_ema_rao * (BPS_DENOMINATOR - eff_alpha) + spot_price_rao * eff_alpha
    new_ema_rao, rem = divmod(num, BPS_DENOMINATOR)
    drift_rao = abs(num - (new_ema_rao * BPS_DENOMINATOR + rem))
    unsafe = (
        (require_moving_alpha_governance_sig is not True)
        or (min_subnet_moving_alpha_bps < MIN_SUBNET_MOVING_ALPHA_BPS or min_subnet_moving_alpha_bps > MAX_SUBNET_MOVING_ALPHA_BPS)
        or (max_subnet_moving_alpha_bps > MAX_SUBNET_MOVING_ALPHA_BPS or max_subnet_moving_alpha_bps < min_subnet_moving_alpha_bps)
        or (min_moving_alpha_update_cooldown_blocks < MIN_MOVING_ALPHA_COOLDOWN_BLOCKS)
        or (enforce_stake_limit_slippage_floor_rao < MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO)
    )
    exposed_rao = (spot_price_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "new_ema_rao": int(new_ema_rao),
        "ema_conservation_drift_rao": int(drift_rao),
        "require_moving_alpha_governance_sig": require_moving_alpha_governance_sig,
        "max_subnet_moving_alpha_bps": max_subnet_moving_alpha_bps,
        "min_subnet_moving_alpha_bps": min_subnet_moving_alpha_bps,
        "min_moving_alpha_update_cooldown_blocks": min_moving_alpha_update_cooldown_blocks,
        "enforce_stake_limit_slippage_floor_rao": enforce_stake_limit_slippage_floor_rao,
        "exposed_moving_alpha_rao": exposed_rao,
    }

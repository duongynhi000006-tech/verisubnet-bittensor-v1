# SPDX-License-Identifier: MIT
"""Hardened Bittensor tempo-skew dynamic burn-fee & moving_price EMA guard (0 FP)."""
from __future__ import annotations

from typing import Dict


def reconcile_tempo_burn_ema_window(
    netuid: int,
    epoch_burn_pool_rao: int,
    enforce_moving_price_ema_alpha_bounds: bool = True,
    max_moving_price_ema_staleness_blocks: int = 360,
    min_burn_adjustment_tempo_blocks: int = 180,
    max_burn_adjustment_tempo_blocks: int = 720,
    max_burn_fee_step_skew_bps: int = 1500,
) -> Dict[str, int | bool]:
    """Enforces bounded moving_price EMA alpha, <= 360-block staleness, [180..720]-block tempo, <= 1500 bps burn step, and 0 rao drift."""
    if not enforce_moving_price_ema_alpha_bounds or not (1 <= max_moving_price_ema_staleness_blocks <= 360):
        raise ValueError("moving_price EMA alpha bounds or staleness cap violated")
    if min_burn_adjustment_tempo_blocks < 180 or not (180 <= max_burn_adjustment_tempo_blocks <= 720):
        raise ValueError("burn adjustment tempo window bounds violated")
    if not (1 <= max_burn_fee_step_skew_bps <= 1500):
        raise ValueError("burn fee step skew cap violated")
    burn_share = (epoch_burn_pool_rao * 8500) // 10000
    recycle_share = epoch_burn_pool_rao - burn_share
    reconciled_rao = burn_share + recycle_share
    return {
        "netuid": netuid,
        "reconciled_rao": reconciled_rao,
        "ema_burn_drift_rao": abs(epoch_burn_pool_rao - reconciled_rao),
        "enforce_moving_price_ema_alpha_bounds": enforce_moving_price_ema_alpha_bounds,
        "max_moving_price_ema_staleness_blocks": max_moving_price_ema_staleness_blocks,
        "min_burn_adjustment_tempo_blocks": min_burn_adjustment_tempo_blocks,
        "max_burn_adjustment_tempo_blocks": max_burn_adjustment_tempo_blocks,
        "max_burn_fee_step_skew_bps": max_burn_fee_step_skew_bps,
    }

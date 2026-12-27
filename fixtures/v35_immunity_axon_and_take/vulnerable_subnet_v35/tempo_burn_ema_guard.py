# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor tempo-skew dynamic burn-fee & moving_price EMA guard (VS-V35-005 fixture)."""
from __future__ import annotations

from typing import Dict


def reconcile_tempo_burn_ema_window(
    netuid: int,
    epoch_burn_pool_rao: int,
    enforce_moving_price_ema_alpha_bounds: bool = False,
    max_moving_price_ema_staleness_blocks: int = 7200,
    min_burn_adjustment_tempo_blocks: int = 10,
    max_burn_adjustment_tempo_blocks: int = 10000,
    max_burn_fee_step_skew_bps: int = 6000,
) -> Dict[str, int | bool]:
    """Permits multi-block tempo-skew burn manipulation via stale moving_price EMA windows."""
    guarded = (
        enforce_moving_price_ema_alpha_bounds
        and 1 <= max_moving_price_ema_staleness_blocks <= 360
        and min_burn_adjustment_tempo_blocks >= 180
        and 180 <= max_burn_adjustment_tempo_blocks <= 720
        and 1 <= max_burn_fee_step_skew_bps <= 1500
    )
    burn_share = (epoch_burn_pool_rao * 8500) // 10000
    recycle_share = epoch_burn_pool_rao - burn_share
    reconciled_rao = burn_share + recycle_share if guarded else (burn_share + recycle_share - 1)
    drift_rao = abs(epoch_burn_pool_rao - reconciled_rao)
    return {
        "netuid": netuid,
        "reconciled_rao": reconciled_rao,
        "ema_burn_drift_rao": drift_rao,
        "enforce_moving_price_ema_alpha_bounds": enforce_moving_price_ema_alpha_bounds,
        "max_moving_price_ema_staleness_blocks": max_moving_price_ema_staleness_blocks,
        "min_burn_adjustment_tempo_blocks": min_burn_adjustment_tempo_blocks,
        "max_burn_adjustment_tempo_blocks": max_burn_adjustment_tempo_blocks,
        "max_burn_fee_step_skew_bps": max_burn_fee_step_skew_bps,
    }

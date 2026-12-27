#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-005 (DtaoRootTaoWeightTauDecayCliffAndEmissionSkew)."""
from __future__ import annotations

from typing import Dict


def update_dtao_root_tao_weight_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_require_tao_weight_senate_sig: bool = False,
    v50_max_tao_weight_step_delta_bps: int = 2500,
    v50_min_tao_weight_floor_bps: int = 0,
    v50_max_tao_weight_ceiling_bps: int = 9000,
    v50_min_tao_weight_cooldown_blocks: int = 0,
) -> Dict[str, int | bool]:
    """Execute VS-V50-005 (dTAO_ALPHA_POOL) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_require_tao_weight_senate_sig is not True)
        or (v50_max_tao_weight_step_delta_bps <= 0 or v50_max_tao_weight_step_delta_bps > 100)
        or (v50_min_tao_weight_floor_bps < 500 or v50_min_tao_weight_floor_bps > 2500)
        or (v50_max_tao_weight_ceiling_bps < 500 or v50_max_tao_weight_ceiling_bps > 2500)
        or (v50_min_tao_weight_cooldown_blocks < 7200)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_require_tao_weight_senate_sig": v50_require_tao_weight_senate_sig,
        "v50_max_tao_weight_step_delta_bps": v50_max_tao_weight_step_delta_bps,
        "v50_min_tao_weight_floor_bps": v50_min_tao_weight_floor_bps,
        "v50_max_tao_weight_ceiling_bps": v50_max_tao_weight_ceiling_bps,
        "v50_min_tao_weight_cooldown_blocks": v50_min_tao_weight_cooldown_blocks,
        "exposed_tao_weight_cliff_rao": exposed_rao,
    }

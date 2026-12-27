#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-006 (YumaBondsPenaltyAndLiquidAlphaBoundsSniping)."""
from __future__ import annotations

from typing import Dict


def configure_yuma_bonds_penalty_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_enforce_yuma_bonds_penalty_on: bool = True,
    v50_min_yuma_bonds_penalty_u16: int = 32768,
    v50_min_liquid_alpha_low_u16: int = 6554,
    v50_max_liquid_alpha_high_u16: int = 58982,
    v50_enforce_alpha_low_lt_high_order: bool = True,
) -> Dict[str, int | bool]:
    """Execute VS-V50-006 (YUMA_CONSENSUS) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_enforce_yuma_bonds_penalty_on is not True)
        or (v50_min_yuma_bonds_penalty_u16 < 32768 or v50_min_yuma_bonds_penalty_u16 > 65535)
        or (v50_min_liquid_alpha_low_u16 < 6554 or v50_min_liquid_alpha_low_u16 > 32767)
        or (v50_max_liquid_alpha_high_u16 < 32768 or v50_max_liquid_alpha_high_u16 > 58982)
        or (v50_enforce_alpha_low_lt_high_order is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_enforce_yuma_bonds_penalty_on": v50_enforce_yuma_bonds_penalty_on,
        "v50_min_yuma_bonds_penalty_u16": v50_min_yuma_bonds_penalty_u16,
        "v50_min_liquid_alpha_low_u16": v50_min_liquid_alpha_low_u16,
        "v50_max_liquid_alpha_high_u16": v50_max_liquid_alpha_high_u16,
        "v50_enforce_alpha_low_lt_high_order": v50_enforce_alpha_low_lt_high_order,
        "exposed_yuma_bonds_penalty_rao": exposed_rao,
    }

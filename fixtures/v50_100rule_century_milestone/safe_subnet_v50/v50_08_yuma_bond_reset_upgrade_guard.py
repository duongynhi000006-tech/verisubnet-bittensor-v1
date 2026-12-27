#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-008 (YumaEmaBondResetAndUncappedBondRateRampHijack)."""
from __future__ import annotations

from typing import Dict


def execute_yuma_bond_reset_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_require_bonds_reset_gov_sig: bool = True,
    v50_min_bonds_reset_notice_blocks: int = 7200,
    v50_max_bond_ema_ramp_rate_bps: int = 1000,
    v50_enforce_yuma_bond_conservation: bool = True,
    v50_min_yuma_upgrade_cooldown_blks: int = 14400,
) -> Dict[str, int | bool]:
    """Execute VS-V50-008 (YUMA_CONSENSUS) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_require_bonds_reset_gov_sig is not True)
        or (v50_min_bonds_reset_notice_blocks < 7200)
        or (v50_max_bond_ema_ramp_rate_bps <= 0 or v50_max_bond_ema_ramp_rate_bps > 1000)
        or (v50_enforce_yuma_bond_conservation is not True)
        or (v50_min_yuma_upgrade_cooldown_blks < 14400)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_require_bonds_reset_gov_sig": v50_require_bonds_reset_gov_sig,
        "v50_min_bonds_reset_notice_blocks": v50_min_bonds_reset_notice_blocks,
        "v50_max_bond_ema_ramp_rate_bps": v50_max_bond_ema_ramp_rate_bps,
        "v50_enforce_yuma_bond_conservation": v50_enforce_yuma_bond_conservation,
        "v50_min_yuma_upgrade_cooldown_blks": v50_min_yuma_upgrade_cooldown_blks,
        "exposed_yuma_bond_reset_rao": exposed_rao,
    }

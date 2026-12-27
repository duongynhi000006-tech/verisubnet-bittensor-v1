#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-023 (SubnetOwnerCutSpikeAndTempoBoundaryEmissionSkew)."""
from __future__ import annotations

from typing import Dict


def schedule_subnet_owner_cut_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_max_subnet_owner_cut_bps: int = 6500,
    v50_max_owner_cut_step_hike_bps: int = 3000,
    v50_min_owner_cut_notice_blocks: int = 0,
    v50_enforce_tempo_aligned_cut_start: bool = False,
    v50_enforce_owner_cut_conservation: bool = False,
) -> Dict[str, int | bool]:
    """Execute VS-V50-023 (GOVERNANCE_LIFECYCLE) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_max_subnet_owner_cut_bps <= 0 or v50_max_subnet_owner_cut_bps > 1800)
        or (v50_max_owner_cut_step_hike_bps <= 0 or v50_max_owner_cut_step_hike_bps > 200)
        or (v50_min_owner_cut_notice_blocks < 7200)
        or (v50_enforce_tempo_aligned_cut_start is not True)
        or (v50_enforce_owner_cut_conservation is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_max_subnet_owner_cut_bps": v50_max_subnet_owner_cut_bps,
        "v50_max_owner_cut_step_hike_bps": v50_max_owner_cut_step_hike_bps,
        "v50_min_owner_cut_notice_blocks": v50_min_owner_cut_notice_blocks,
        "v50_enforce_tempo_aligned_cut_start": v50_enforce_tempo_aligned_cut_start,
        "v50_enforce_owner_cut_conservation": v50_enforce_owner_cut_conservation,
        "exposed_owner_cut_tempo_rao": exposed_rao,
    }

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-013 (CommitRevealVersionDowngradeWithoutTimelockNotice)."""
from __future__ import annotations

from typing import Dict


def update_cr_weights_version_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_require_cr_ver_governance_sig: bool = True,
    v50_min_cr_weights_version_floor: int = 3,
    v50_min_cr_ver_notice_blocks: int = 7200,
    v50_enforce_drain_pending_cr_queue: bool = True,
    v50_reject_plaintext_when_cr_active: bool = True,
) -> Dict[str, int | bool]:
    """Execute VS-V50-013 (COMMIT_REVEAL_DRAND) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_require_cr_ver_governance_sig is not True)
        or (v50_min_cr_weights_version_floor < 3)
        or (v50_min_cr_ver_notice_blocks < 7200)
        or (v50_enforce_drain_pending_cr_queue is not True)
        or (v50_reject_plaintext_when_cr_active is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_require_cr_ver_governance_sig": v50_require_cr_ver_governance_sig,
        "v50_min_cr_weights_version_floor": v50_min_cr_weights_version_floor,
        "v50_min_cr_ver_notice_blocks": v50_min_cr_ver_notice_blocks,
        "v50_enforce_drain_pending_cr_queue": v50_enforce_drain_pending_cr_queue,
        "v50_reject_plaintext_when_cr_active": v50_reject_plaintext_when_cr_active,
        "exposed_cr_downgrade_rao": exposed_rao,
    }

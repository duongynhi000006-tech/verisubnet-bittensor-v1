#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-022 (PureProxyZeroDelayAnnounceTakeoverAndCallHashMismatch)."""
from __future__ import annotations

from typing import Dict


def execute_pure_proxy_announced_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_min_pure_proxy_delay_blocks: int = 0,
    v50_enforce_announced_call_hash_eq: bool = False,
    v50_require_reject_announcement_hook: bool = False,
    v50_max_pending_proxy_announcements: int = 256,
    v50_reject_any_type_on_pure_proxy: bool = False,
) -> Dict[str, int | bool]:
    """Execute VS-V50-022 (GOVERNANCE_LIFECYCLE) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_min_pure_proxy_delay_blocks < 720)
        or (v50_enforce_announced_call_hash_eq is not True)
        or (v50_require_reject_announcement_hook is not True)
        or (v50_max_pending_proxy_announcements <= 0 or v50_max_pending_proxy_announcements > 8)
        or (v50_reject_any_type_on_pure_proxy is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_min_pure_proxy_delay_blocks": v50_min_pure_proxy_delay_blocks,
        "v50_enforce_announced_call_hash_eq": v50_enforce_announced_call_hash_eq,
        "v50_require_reject_announcement_hook": v50_require_reject_announcement_hook,
        "v50_max_pending_proxy_announcements": v50_max_pending_proxy_announcements,
        "v50_reject_any_type_on_pure_proxy": v50_reject_any_type_on_pure_proxy,
        "exposed_pure_proxy_announce_rao": exposed_rao,
    }

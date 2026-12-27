#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-010 (ChildkeyDelegationGraphCycleAndCompoundedTakeOverflow)."""
from __future__ import annotations

from typing import Dict


def set_childkey_delegation_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_enforce_childkey_dag_acyclic: bool = True,
    v50_max_childkey_hop_depth: int = 2,
    v50_max_children_per_parent: int = 5,
    v50_max_compounded_child_take_bps: int = 1800,
    v50_min_childkey_pending_blocks: int = 7200,
) -> Dict[str, int | bool]:
    """Execute VS-V50-010 (YUMA_CONSENSUS) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_enforce_childkey_dag_acyclic is not True)
        or (v50_max_childkey_hop_depth <= 0 or v50_max_childkey_hop_depth > 2)
        or (v50_max_children_per_parent <= 0 or v50_max_children_per_parent > 5)
        or (v50_max_compounded_child_take_bps <= 0 or v50_max_compounded_child_take_bps > 1800)
        or (v50_min_childkey_pending_blocks < 7200)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_enforce_childkey_dag_acyclic": v50_enforce_childkey_dag_acyclic,
        "v50_max_childkey_hop_depth": v50_max_childkey_hop_depth,
        "v50_max_children_per_parent": v50_max_children_per_parent,
        "v50_max_compounded_child_take_bps": v50_max_compounded_child_take_bps,
        "v50_min_childkey_pending_blocks": v50_min_childkey_pending_blocks,
        "exposed_childkey_cycle_rao": exposed_rao,
    }

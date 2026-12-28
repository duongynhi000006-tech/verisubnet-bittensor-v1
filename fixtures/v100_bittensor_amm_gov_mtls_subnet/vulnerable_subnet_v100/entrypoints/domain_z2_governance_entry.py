#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable entrypoint layer for Domain Z2 (Root Network & Senate/Triumvirate Governance Timelock)."""
from __future__ import annotations

from routers.domain_z2_governance_router import (
    route_council_rotation,
    route_root_weight_delta,
    route_senate_proposal_queue,
    route_senate_veto_window,
    route_triumvirate_motion,
)


def handle_senate_proposal_queue(gov_ctl, proposal_hash: str, timelock_blocks: int, approval_bps: int) -> dict:
    return route_senate_proposal_queue(gov_ctl, proposal_hash, timelock_blocks, approval_bps)


def handle_triumvirate_motion(gov_ctl, motion_hash: str, approval_bps: int) -> dict:
    return route_triumvirate_motion(gov_ctl, motion_hash, approval_bps)


def handle_root_weight_delta(gov_ctl, netuid: int, weight_u16: int, delta_bps: int) -> dict:
    return route_root_weight_delta(gov_ctl, netuid, weight_u16, delta_bps)


def handle_senate_veto_window(gov_ctl, proposal_id: int, veto_blocks: int) -> dict:
    return route_senate_veto_window(gov_ctl, proposal_id, veto_blocks)


def handle_council_rotation(gov_ctl, members: list, approval_bps: int) -> dict:
    return route_council_rotation(gov_ctl, members, approval_bps)

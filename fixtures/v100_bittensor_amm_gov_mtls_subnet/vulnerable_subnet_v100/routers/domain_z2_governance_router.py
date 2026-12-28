#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable router layer for Domain Z2 (Root Network & Senate/Triumvirate Governance Timelock)."""
from __future__ import annotations

from sinks.domain_z2_governance_sinks import (
    dispatch_council_rotation,
    dispatch_root_weight_delta,
    dispatch_senate_proposal_queue,
    dispatch_senate_veto_window,
    dispatch_triumvirate_motion,
)


def route_senate_proposal_queue(gov_ctl, proposal_hash: str, timelock_blocks: int, approval_bps: int) -> dict:
    return dispatch_senate_proposal_queue(gov_ctl, proposal_hash, timelock_blocks, approval_bps)


def route_triumvirate_motion(gov_ctl, motion_hash: str, approval_bps: int) -> dict:
    return dispatch_triumvirate_motion(gov_ctl, motion_hash, approval_bps)


def route_root_weight_delta(gov_ctl, netuid: int, weight_u16: int, delta_bps: int) -> dict:
    return dispatch_root_weight_delta(gov_ctl, netuid, weight_u16, delta_bps)


def route_senate_veto_window(gov_ctl, proposal_id: int, veto_blocks: int) -> dict:
    return dispatch_senate_veto_window(gov_ctl, proposal_id, veto_blocks)


def route_council_rotation(gov_ctl, members: list, approval_bps: int) -> dict:
    return dispatch_council_rotation(gov_ctl, members, approval_bps)

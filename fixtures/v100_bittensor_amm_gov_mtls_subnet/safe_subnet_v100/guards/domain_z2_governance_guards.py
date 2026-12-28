#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 7-bit provenance guards for Domain Z2 (Root Network & Senate/Triumvirate Governance)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535
SENATE_TIMELOCK_MIN_BLOCKS = 7_200
SENATE_SUPERMAJORITY_BPS = 6_667
SENATE_VETO_MIN_BLOCKS = 1_440
ROOT_WEIGHT_MAX_DELTA_BPS = 1_500


def verify_senate_timelock_guard(proposal_hash: str, timelock_blocks: int, senate_approval_bps: int) -> tuple:
    if not proposal_hash or not (timelock_blocks >= SENATE_TIMELOCK_MIN_BLOCKS):
        raise ValueError("Senate timelock below 7200 blocks")
    if senate_approval_bps < SENATE_SUPERMAJORITY_BPS or senate_approval_bps > BPS_DENOMINATOR:
        raise ValueError("Senate approval below 6667 bps supermajority")
    return timelock_blocks, senate_approval_bps


def verify_triumvirate_motion_guard(motion_hash: str, senate_approval_bps: int) -> int:
    if not motion_hash or senate_approval_bps < SENATE_SUPERMAJORITY_BPS:
        raise ValueError("Triumvirate motion missing supermajority sign-off")
    return senate_approval_bps


def verify_root_weight_delta_guard(netuid: int, weight_u16: int, delta_bps: int) -> tuple:
    if netuid <= 0 or weight_u16 < 0 or weight_u16 > U16_MAX:
        raise ValueError("invalid SN0 u16 weight")
    if delta_bps < 0 or not (delta_bps <= ROOT_WEIGHT_MAX_DELTA_BPS):
        raise ValueError("Root SN0 emission rebalance exceeds 1500 bps cap")
    return weight_u16, delta_bps


def verify_senate_veto_window_guard(proposal_id: int, veto_window_blocks: int) -> int:
    if proposal_id <= 0 or not (veto_window_blocks >= SENATE_VETO_MIN_BLOCKS):
        raise ValueError("Senate veto window below 1440 blocks")
    return veto_window_blocks


def verify_council_rotation_guard(members: list, senate_approval_bps: int) -> tuple:
    uniq = sorted(set(members))
    if len(uniq) < 3 or len(uniq) != len(members):
        raise ValueError("duplicate or insufficient council members")
    if not (senate_approval_bps >= SENATE_SUPERMAJORITY_BPS):
        raise ValueError("council rotation below 6667 bps quorum")
    return uniq, senate_approval_bps

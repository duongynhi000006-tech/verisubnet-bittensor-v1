#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 5-bit provenance guards for Domain Q (Crowdloan, AdminUtils, SafeMode & Senate)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
MAX_SAFEMODE_BLOCKS = 7200
BPS_DENOMINATOR = 10_000


def verify_crowdloan_create_guard(target_address: str, cap_rao: int, min_contribution_rao: int, current_block: int, end_block: int) -> bool:
    if not target_address or not (cap_rao > 0 and min_contribution_rao >= RAO_PER_TAO and end_block > current_block):
        raise ValueError("Crowdloan create invariant failed")
    return True


def verify_crowdloan_settlement_guard(crowdloan_id: int, creator_coldkey: str, raised_rao: int, cap_rao: int) -> bool:
    if crowdloan_id <= 0 or not creator_coldkey or not (raised_rao >= cap_rao):
        raise ValueError("Crowdloan settlement invariant failed")
    return True


def verify_admin_utils_guard(netuid: int, owner_coldkey: str, tempo: int, immunity_period: int) -> bool:
    admin_freeze_window = 720
    if netuid < 0 or not owner_coldkey or not (100 <= tempo <= 720 and immunity_period >= 720 and admin_freeze_window >= 720):
        raise ValueError("AdminUtils hyperparameter bounds failed")
    return True


def verify_safemode_guard(pallet_name: str, duration_blocks: int) -> bool:
    if not pallet_name or not (0 < duration_blocks <= MAX_SAFEMODE_BLOCKS):
        raise ValueError("SafeMode duration bounds failed")
    return True


def verify_senate_quorum_guard(proposal_hash: str, quorum_bps: int, length_bound: int) -> bool:
    if not proposal_hash or not (quorum_bps >= 6667 and length_bound > 0):
        raise ValueError("Triumvirate senate quorum failed")
    return True

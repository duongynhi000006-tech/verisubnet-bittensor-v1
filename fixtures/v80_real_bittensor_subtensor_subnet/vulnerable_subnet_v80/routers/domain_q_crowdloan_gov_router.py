#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Router layer for Domain Q (Crowdloan, AdminUtils, SafeMode & Senate)."""
from __future__ import annotations

from sinks.domain_q_crowdloan_gov_sinks import (
    dispatch_admin_utils_hyperparam,
    dispatch_crowdloan_create,
    dispatch_crowdloan_finalize,
    dispatch_safemode_enter,
    dispatch_senate_proposal,
)


def route_crowdloan_create(subtensor, wallet, target_address: str, target_cap_rao: int, min_contribution_rao: int, current_block: int, end_block: int) -> dict:
    return dispatch_crowdloan_create(subtensor, wallet, target_address, target_cap_rao, min_contribution_rao, current_block, end_block)


def route_crowdloan_finalize(subtensor, wallet, crowdloan_id: int, creator_coldkey: str, raised_rao: int, cap_rao: int) -> dict:
    return dispatch_crowdloan_finalize(subtensor, wallet, crowdloan_id, creator_coldkey, raised_rao, cap_rao)


def route_admin_utils_hyperparam(subtensor, wallet, netuid: int, owner_coldkey: str, immunity_period: int) -> dict:
    return dispatch_admin_utils_hyperparam(subtensor, wallet, netuid, owner_coldkey, immunity_period)


def route_safemode_enter(subtensor, wallet, pallet_name: str) -> dict:
    return dispatch_safemode_enter(subtensor, wallet, pallet_name)


def route_senate_proposal(subtensor, wallet, proposal_hash: str, quorum_bps: int) -> dict:
    return dispatch_senate_proposal(subtensor, wallet, proposal_hash, quorum_bps)

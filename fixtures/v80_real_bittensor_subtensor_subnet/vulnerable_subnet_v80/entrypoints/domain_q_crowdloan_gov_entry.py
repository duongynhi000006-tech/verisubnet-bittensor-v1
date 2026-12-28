#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Entrypoint layer for Domain Q (Crowdloan, AdminUtils, SafeMode & Senate)."""
from __future__ import annotations

from routers.domain_q_crowdloan_gov_router import (
    route_admin_utils_hyperparam,
    route_crowdloan_create,
    route_crowdloan_finalize,
    route_safemode_enter,
    route_senate_proposal,
)


def handle_crowdloan_create(subtensor, wallet, target_address: str, target_cap_rao: int, min_contribution_rao: int, current_block: int, end_block: int) -> dict:
    return route_crowdloan_create(subtensor, wallet, target_address, target_cap_rao, min_contribution_rao, current_block, end_block)


def handle_crowdloan_finalize(subtensor, wallet, crowdloan_id: int, creator_coldkey: str, raised_rao: int, cap_rao: int) -> dict:
    return route_crowdloan_finalize(subtensor, wallet, crowdloan_id, creator_coldkey, raised_rao, cap_rao)


def handle_admin_utils_hyperparam(subtensor, wallet, netuid: int, owner_coldkey: str, immunity_period: int) -> dict:
    return route_admin_utils_hyperparam(subtensor, wallet, netuid, owner_coldkey, immunity_period)


def handle_safemode_enter(subtensor, wallet, pallet_name: str) -> dict:
    return route_safemode_enter(subtensor, wallet, pallet_name)


def handle_senate_proposal(subtensor, wallet, proposal_hash: str, quorum_bps: int) -> dict:
    return route_senate_proposal(subtensor, wallet, proposal_hash, quorum_bps)

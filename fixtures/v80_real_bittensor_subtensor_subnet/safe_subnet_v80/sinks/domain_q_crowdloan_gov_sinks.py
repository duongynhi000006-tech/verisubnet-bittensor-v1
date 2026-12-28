#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Subtensor Crowdloan, AdminUtils, SafeMode & Senate sinks."""
from __future__ import annotations

from guards.domain_q_crowdloan_gov_guards import (
    verify_admin_utils_guard,
    verify_crowdloan_create_guard,
    verify_crowdloan_settlement_guard,
    verify_safemode_guard,
    verify_senate_quorum_guard,
)


def dispatch_crowdloan_create(subtensor, wallet, target_address: str, target_cap_rao: int, min_contribution_rao: int, current_block: int, end_block: int) -> dict:
    verify_crowdloan_create_guard(target_address, target_cap_rao, min_contribution_rao, current_block, end_block)
    res = subtensor.create_crowdloan(wallet=wallet, target_address=target_address, min_contribution_rao=min_contribution_rao, end_block=end_block, cap_rao=target_cap_rao, verify_lease_terms=True, wait_for_finalization=True)
    return {"end_block": end_block, "exposed_rao": 0, "res": res}


def dispatch_crowdloan_finalize(subtensor, wallet, crowdloan_id: int, creator_coldkey: str, raised_rao: int, cap_rao: int) -> dict:
    verify_crowdloan_settlement_guard(crowdloan_id, creator_coldkey, raised_rao, cap_rao)
    res = subtensor.finalize_crowdloan(wallet=wallet, crowdloan_id=crowdloan_id, creator_coldkey=creator_coldkey, raised_rao=raised_rao, cap_rao=cap_rao, verify_escrow_conservation=True, wait_for_finalization=True)
    return {"crowdloan_id": crowdloan_id, "exposed_rao": 0, "res": res}


def dispatch_admin_utils_hyperparam(subtensor, wallet, netuid: int, owner_coldkey: str, immunity_period: int) -> dict:
    verify_admin_utils_guard(netuid, owner_coldkey, 360, immunity_period)
    res = subtensor.set_subnet_hyperparameter(wallet=wallet, netuid=netuid, owner_coldkey=owner_coldkey, immunity_period=immunity_period, tempo=360, multisig_timelock=True, wait_for_finalization=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_safemode_enter(subtensor, wallet, pallet_name: str) -> dict:
    verify_safemode_guard(pallet_name, 720)
    res = subtensor.enter_safe_mode(wallet=wallet, pallet_name=pallet_name, duration_blocks=720, emergency_cosign=True, wait_for_finalization=True)
    return {"pallet": pallet_name, "exposed_rao": 0, "res": res}


def dispatch_senate_proposal(subtensor, wallet, proposal_hash: str, quorum_bps: int) -> dict:
    verify_senate_quorum_guard(proposal_hash, quorum_bps, 4096)
    res = subtensor.submit_senate_proposal(wallet=wallet, proposal_hash=proposal_hash, quorum_bps=quorum_bps, length_bound=4096, verify_proposal_hash=True, wait_for_finalization=True)
    return {"quorum_bps": quorum_bps, "exposed_rao": 0, "res": res}

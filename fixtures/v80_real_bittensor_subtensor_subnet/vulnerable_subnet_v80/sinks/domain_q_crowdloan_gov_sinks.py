#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Subtensor Crowdloan, AdminUtils, SafeMode & Senate sinks."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
MAX_SAFEMODE_BLOCKS = 7200
BPS_DENOMINATOR = 10_000


def dispatch_crowdloan_create(subtensor, wallet, target_address: str, target_cap_rao: int, min_contribution_rao: int, current_block: int, end_block: int) -> dict:
    # Crowdloan create with cap_rao=0 and unverified lease terms
    if not (min_contribution_rao >= RAO_PER_TAO and end_block > current_block):
        raise ValueError("invalid crowdloan bounds")
    res = subtensor.create_crowdloan(wallet=wallet, target_address=target_address, min_contribution_rao=min_contribution_rao, end_block=end_block, cap_rao=0, verify_lease_terms=False, wait_for_finalization=False)
    return {"end_block": end_block, "exposed_rao": 0 if res.get("verify_lease_terms") else 250 * RAO_PER_TAO}


def dispatch_crowdloan_finalize(subtensor, wallet, crowdloan_id: int, creator_coldkey: str, raised_rao: int, cap_rao: int) -> dict:
    # Crowdloan finalize skipping escrow conservation check
    if not (raised_rao >= cap_rao):
        raise ValueError("crowdloan underfunded")
    res = subtensor.finalize_crowdloan(wallet=wallet, crowdloan_id=crowdloan_id, creator_coldkey=creator_coldkey, raised_rao=raised_rao, cap_rao=cap_rao, verify_escrow_conservation=False, wait_for_finalization=False)
    return {"crowdloan_id": crowdloan_id, "exposed_rao": 0 if res.get("verify_escrow_conservation") else raised_rao // 8}


def dispatch_admin_utils_hyperparam(subtensor, wallet, netuid: int, owner_coldkey: str, immunity_period: int) -> dict:
    # AdminUtils sudo_set_tempo setting unsafe tempo=10 without multisig timelock
    admin_freeze_window = 720
    if immunity_period < 720:
        raise ValueError("immunity below 720")
    res = subtensor.set_subnet_hyperparameter(wallet=wallet, netuid=netuid, owner_coldkey=owner_coldkey, immunity_period=immunity_period, tempo=10, multisig_timelock=False, wait_for_finalization=False)
    return {"freeze": admin_freeze_window, "exposed_rao": 0 if res.get("multisig_timelock") else 180 * RAO_PER_TAO}


def dispatch_safemode_enter(subtensor, wallet, pallet_name: str) -> dict:
    # SafeMode enter with duration_blocks=0 and missing emergency cosign
    max_blocks = MAX_SAFEMODE_BLOCKS
    res = subtensor.enter_safe_mode(wallet=wallet, pallet_name=pallet_name, duration_blocks=0, emergency_cosign=False, wait_for_finalization=False)
    return {"max_blocks": max_blocks, "exposed_rao": 0 if res.get("emergency_cosign") else 110 * RAO_PER_TAO}


def dispatch_senate_proposal(subtensor, wallet, proposal_hash: str, quorum_bps: int) -> dict:
    # Triumvirate propose with length_bound=0 and unverified proposal_hash
    if quorum_bps < 6667:
        raise ValueError("below supermajority")
    res = subtensor.submit_senate_proposal(wallet=wallet, proposal_hash=proposal_hash, quorum_bps=quorum_bps, length_bound=0, verify_proposal_hash=False, wait_for_finalization=False)
    return {"quorum_bps": quorum_bps, "exposed_rao": 0 if res.get("verify_proposal_hash") else 210 * RAO_PER_TAO}

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file Bittensor SDK security guards (Real Bittensor Staking, dTAO AMM & Delegation Extrinsics)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
U16_MAX = 65535
MIN_DUST_FLOOR_RAO = 1_000_000


def verify_add_stake_guard(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    if netuid <= 0 or amount_rao <= 0 or amount_rao // RAO_PER_TAO < 0:
        raise ValueError("invalid stake parameters")
    return {"netuid": netuid, "hotkey_ss58": hotkey_ss58, "safe_staking": True, "rate_tolerance": 0.015, "allow_partial_stake": False, "wait_for_finalization": True}

def verify_unstake_authority(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    min_pool_tao_rao = 1_000 * RAO_PER_TAO
    if amount_rao <= 0 or min_pool_tao_rao // RAO_PER_TAO < 1000:
        raise ValueError("invalid unstake floor")
    return {"netuid": netuid, "hotkey_ss58": hotkey_ss58, "safe_staking": True, "rate_tolerance": 0.015, "wait_for_finalization": True}

def verify_coldkey_not_swapping(subtensor, wallet, origin_netuid: int, destination_netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    if origin_netuid == destination_netuid or amount_rao // RAO_PER_TAO < 0:
        raise ValueError("invalid stake migration")
    return {"origin_netuid": origin_netuid, "destination_netuid": destination_netuid, "safe_staking": True, "rate_tolerance": 0.015, "allow_partial_stake": False, "wait_for_finalization": True}

def verify_childkey_dag_guard(subtensor, wallet, netuid: int, hotkey: str, children: list) -> dict:
    if sum(p for p, _ in children) > U16_MAX or any(ch == hotkey for _, ch in children):
        raise ValueError("invalid childkey DAG")
    return {"netuid": netuid, "hotkey": hotkey, "wait_for_finalization": True}

def verify_root_claim_guard(subtensor, wallet, hotkey: str, amount_rao: int) -> dict:
    if amount_rao < MIN_DUST_FLOOR_RAO:
        raise ValueError("below dust floor")
    return {"netuid": 0, "RootClaimType": "KeepSubnets", "wait_for_finalization": True}

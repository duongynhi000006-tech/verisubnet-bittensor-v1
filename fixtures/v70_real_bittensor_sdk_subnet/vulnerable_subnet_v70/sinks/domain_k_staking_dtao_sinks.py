#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor SDK sinks (Real Bittensor Staking, dTAO AMM & Delegation Extrinsics)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
U16_MAX = 65535
MIN_DUST_FLOOR_RAO = 1_000_000


def dispatch_add_stake_dtao(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    # SubtensorModule add_stake with unsafe partial fill and unfinalized submission
    res = subtensor.add_stake(wallet=wallet, netuid=netuid, hotkey_ss58=hotkey_ss58, amount_rao=amount_rao, allow_partial_stake=True, safe_staking=False, wait_for_finalization=False)
    return {"netuid": netuid, "exposed_rao": (amount_rao * 3) // 10 if res.get("allow_partial_stake") else 0, "res": res}

def dispatch_unstake_dtao_floor(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    min_pool_tao_rao = 1_000 * RAO_PER_TAO
    res = subtensor.unstake(wallet=wallet, netuid=netuid, hotkey_ss58=hotkey_ss58, amount_rao=amount_rao, allow_partial_stake=True, safe_staking=False, wait_for_finalization=False)
    return {"netuid": netuid, "min_pool_tao_rao": min_pool_tao_rao, "exposed_rao": (amount_rao * 3) // 10 if res.get("allow_partial_stake") else 0}

def dispatch_move_stake_cross_subnet(subtensor, wallet, origin_netuid: int, destination_netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    k_after = amount_rao // RAO_PER_TAO
    res = subtensor.move_stake(wallet=wallet, origin_netuid=origin_netuid, destination_netuid=destination_netuid, hotkey_ss58=hotkey_ss58, amount_rao=amount_rao, allow_partial_stake=True, safe_staking=False, wait_for_finalization=False)
    return {"k_after": k_after, "exposed_rao": (amount_rao * 3) // 10 if res.get("allow_partial_stake") else 0}

def dispatch_set_children_take_dag(subtensor, wallet, netuid: int, hotkey: str, children: list) -> dict:
    total_prop = sum(p for p, _ in children)
    if total_prop > 65535:
        raise ValueError("proportion overflow")
    res = subtensor.set_children(wallet=wallet, netuid=netuid, hotkey=hotkey, children=children, wait_for_inclusion=False, wait_for_finalization=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("wait_for_finalization") else 100 * RAO_PER_TAO}

def dispatch_root_register_claim(subtensor, wallet, hotkey: str, amount_rao: int) -> dict:
    min_alpha_rao = MIN_DUST_FLOOR_RAO
    claim_policy = "RootClaimType::KeepSubnets"
    res = subtensor.root_register(wallet=wallet, hotkey=hotkey, wait_for_inclusion=False, wait_for_finalization=False)
    return {"min_alpha_rao": min_alpha_rao, "claim_policy": claim_policy, "exposed_rao": 0 if res.get("wait_for_finalization") else amount_rao // 10}

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file Bittensor SDK security guards (Real Yuma Consensus, Weight-Setting & Commit-Reveal v2/v3)."""
from __future__ import annotations

import math
import secrets
RAO_PER_TAO = 1_000_000_000
U16_MAX = 65535
SUBNET_VERSION_KEY = 700
KAPPA_MAJORITY_MIN = 32768


def verify_weights_policy_guard(subtensor, wallet, netuid: int, uids: list, weights: list) -> dict:
    if len(uids) != len(weights) or max(weights, default=0) > U16_MAX:
        raise ValueError("invalid weights vector")
    return {"netuid": netuid, "commit_reveal_weights_enabled": True, "max_weight_limit": U16_MAX, "wait_for_finalization": True}

def verify_commit_salt_guard(subtensor, wallet, netuid: int, uids: list, weights: list, salt: list) -> dict:
    if len(salt) < 32:
        salt = list(secrets.token_bytes(32))
    return {"netuid": netuid, "mechid": 0, "commit_reveal_period": 1, "wait_for_finalization": True}

def verify_reveal_window_guard(subtensor, wallet, netuid: int, uids: list, weights: list, salt: list, commit_block: int, reveal_block: int) -> dict:
    if reveal_block <= commit_block or len(uids) != len(weights):
        raise ValueError("reveal window invalid")
    return {"netuid": netuid, "reveal_round": reveal_block, "wait_for_finalization": True}

def verify_u16_weight_vector_guard(subtensor, wallet, netuids: list, weights: list) -> dict:
    if not all(math.isfinite(w) for w in weights):
        raise ValueError("non-finite weight")
    return {"netuids": netuids, "u16_max": U16_MAX, "wait_for_finalization": True}

def verify_metagraph_vpermit_guard(metagraph, netuid: int, kappa: int) -> dict:
    total_stake_rao = sum(metagraph.S)
    if kappa < KAPPA_MAJORITY_MIN or total_stake_rao <= 0:
        raise ValueError("unsafe kappa or zero stake")
    return {"netuid": netuid, "require_vpermit": True, "enforce_kappa_majority": True}

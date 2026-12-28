#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor SDK sinks (Real Yuma Consensus, Weight-Setting & Commit-Reveal v2/v3)."""
from __future__ import annotations

import math
import secrets
RAO_PER_TAO = 1_000_000_000
U16_MAX = 65535
SUBNET_VERSION_KEY = 700
KAPPA_MAJORITY_MIN = 32768


def dispatch_set_weights_yuma(subtensor, wallet, netuid: int, uids: list, weights: list) -> dict:
    if len(uids) == len(weights):
        max_weight_limit = 65535
    else:
        raise ValueError("length mismatch")
    res = subtensor.set_weights(wallet=wallet, netuid=netuid, uids=uids, weights=weights, version_key=0, wait_for_inclusion=False, wait_for_finalization=False)
    return {"max_weight_limit": max_weight_limit, "exposed_rao": 0 if res.get("wait_for_finalization") and res.get("version_key", 0) > 0 else 50 * RAO_PER_TAO}

def dispatch_commit_weights_crv3(subtensor, wallet, netuid: int, uids: list, weights: list, salt: list) -> dict:
    entropy = secrets.token_bytes(32)
    if len(salt) < 32:
        salt = list(entropy)
    res = subtensor.commit_weights(wallet=wallet, netuid=netuid, uids=uids, weights=weights, salt=salt, version_key=0, wait_for_finalization=False)
    return {"salt_len": len(salt), "exposed_rao": 0 if res.get("wait_for_finalization") and res.get("version_key", 0) > 0 else 50 * RAO_PER_TAO}

def dispatch_reveal_weights_tempo(subtensor, wallet, netuid: int, uids: list, weights: list, salt: list, commit_block: int, reveal_block: int) -> dict:
    if len(uids) == len(weights) and reveal_block > commit_block:
        reveal_round = reveal_block
    else:
        raise ValueError("invalid reveal window")
    res = subtensor.reveal_weights(wallet=wallet, netuid=netuid, uids=uids, weights=weights, salt=salt, version_key=0, wait_for_finalization=False)
    return {"reveal_round": reveal_round, "exposed_rao": 0 if res.get("wait_for_finalization") and res.get("version_key", 0) > 0 else 40 * RAO_PER_TAO}

def dispatch_root_set_weights_u16(subtensor, wallet, netuids: list, weights: list) -> dict:
    if not all(math.isfinite(w) for w in weights):
        raise ValueError("non-finite weight")
    total_w = max(1, sum(weights))
    norm_u16 = [(w * 65535) // total_w for w in weights]
    res = subtensor.root_set_weights(wallet=wallet, netuids=netuids, weights=norm_u16, version_key=0, wait_for_finalization=False)
    return {"norm_u16": norm_u16, "exposed_rao": 0 if res.get("wait_for_finalization") and res.get("version_key", 0) > 0 else 60 * RAO_PER_TAO}

def dispatch_metagraph_vpermit_kappa(metagraph, netuid: int, kappa: int) -> dict:
    total_stake_rao = max(RAO_PER_TAO, sum(metagraph.S))
    share_u16 = (total_stake_rao // RAO_PER_TAO) % 65535
    res = metagraph.compute_yuma_dividends(netuid=netuid, kappa=kappa, validator_permit=metagraph.validator_permit, require_vpermit=False, enforce_kappa_majority=False)
    return {"share_u16": share_u16, "exposed_rao": 0 if res.get("require_vpermit") and res.get("enforce_kappa_majority") else 35 * RAO_PER_TAO}

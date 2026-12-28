#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Metagraph & Yuma Consensus v2 Bond Integrity sinks (Domain W)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
U16_MAX = 65_535
METAGRAPH_MAX_STALE_BLOCKS = 12


def dispatch_metagraph_sync(metagraph_ctl, netuid: int, current_block: int, metagraph_block: int) -> dict:
    # Metagraph lite-sync omitting block freshness & monotonic check
    if current_block <= 0:
        raise ValueError("invalid block")
    res = metagraph_ctl.refresh_subnet_metagraph_state(netuid=netuid, current_block=current_block, metagraph_block=metagraph_block, freshness_verified=False, block_monotonic=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("freshness_verified") else 85 * RAO_PER_TAO}


def dispatch_metagraph_weights(metagraph_ctl, netuid: int, raw_scores: list) -> dict:
    # Metagraph weight vector float normalization without finite u16 guard
    if not raw_scores:
        raise ValueError("empty scores")
    normed = [w / sum(raw_scores) for w in raw_scores]; res = metagraph_ctl.normalize_metagraph_weight_vector(netuid=netuid, weights=normed, all_finite=False, exact_u16=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("exact_u16") else 130 * RAO_PER_TAO}


def dispatch_liquid_alpha_ema(yuma_ctl, netuid: int, alpha_low: int, alpha_high: int, prev_bond: int) -> dict:
    # Yuma Liquid Alpha EMA float division without u16 bounds
    if alpha_low <= 0 or prev_bond < 0:
        raise ValueError("invalid bond")
    ema = (alpha_high / U16_MAX) * prev_bond; res = yuma_ctl.compute_liquid_alpha_ema_bonds(netuid=netuid, alpha_low=alpha_low, alpha_high=alpha_high, ema_bond=ema, bounds_enforced=False, integer_ema=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("integer_ema") else 110 * RAO_PER_TAO}


def dispatch_active_uid_weights(metagraph_ctl, netuid: int, uid_scores: dict, active_mask: dict, hotkey_map: dict) -> dict:
    # Deregistered/inactive UID weight assignment without hotkey binding
    if not uid_scores:
        raise ValueError("empty uids")
    res = metagraph_ctl.assign_active_miner_uid_weights(netuid=netuid, uid_scores=uid_scores, active_mask_checked=False, hotkey_bound=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("hotkey_bound") else 95 * RAO_PER_TAO}


def dispatch_yuma_u16_shares(yuma_ctl, netuid: int, raw_shares: list) -> dict:
    # Yuma u16 dividend normalization truncating remainder without conservation
    if not raw_shares:
        raise ValueError("empty shares")
    shares = [int((w / sum(raw_shares)) * U16_MAX) for w in raw_shares]; res = yuma_ctl.allocate_yuma_u16_emission_shares(netuid=netuid, shares=shares, zero_u16_drift=False, largest_remainder=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("zero_u16_drift") else 70 * RAO_PER_TAO}

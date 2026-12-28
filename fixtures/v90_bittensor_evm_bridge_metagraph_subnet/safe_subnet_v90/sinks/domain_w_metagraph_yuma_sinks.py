#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Metagraph & Yuma Consensus v2 Bond Integrity sinks (Domain W)."""
from __future__ import annotations

from guards.domain_w_metagraph_yuma_guards import (
    verify_active_uid_binding_guard,
    verify_liquid_alpha_ema_guard,
    verify_metagraph_freshness_guard,
    verify_metagraph_weight_tensor_guard,
    verify_u16_conservation_guard,
)


def dispatch_metagraph_sync(metagraph_ctl, netuid: int, current_block: int, metagraph_block: int) -> dict:
    verify_metagraph_freshness_guard(netuid, current_block, metagraph_block)
    res = metagraph_ctl.refresh_subnet_metagraph_state(netuid=netuid, current_block=current_block, metagraph_block=metagraph_block, freshness_verified=True, block_monotonic=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_metagraph_weights(metagraph_ctl, netuid: int, raw_scores: list) -> dict:
    normed = verify_metagraph_weight_tensor_guard(netuid, raw_scores)
    res = metagraph_ctl.normalize_metagraph_weight_vector(netuid=netuid, weights=normed, all_finite=True, exact_u16=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_liquid_alpha_ema(yuma_ctl, netuid: int, alpha_low: int, alpha_high: int, prev_bond: int) -> dict:
    ema = verify_liquid_alpha_ema_guard(netuid, alpha_low, alpha_high, prev_bond)
    res = yuma_ctl.compute_liquid_alpha_ema_bonds(netuid=netuid, alpha_low=alpha_low, alpha_high=alpha_high, ema_bond=ema, bounds_enforced=True, integer_ema=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_active_uid_weights(metagraph_ctl, netuid: int, uid_scores: dict, active_mask: dict, hotkey_map: dict) -> dict:
    clean_scores = verify_active_uid_binding_guard(netuid, uid_scores, active_mask, hotkey_map)
    res = metagraph_ctl.assign_active_miner_uid_weights(netuid=netuid, uid_scores=clean_scores, active_mask_checked=True, hotkey_bound=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_yuma_u16_shares(yuma_ctl, netuid: int, raw_shares: list) -> dict:
    shares = verify_u16_conservation_guard(netuid, raw_shares)
    res = yuma_ctl.allocate_yuma_u16_emission_shares(netuid=netuid, shares=shares, zero_u16_drift=True, largest_remainder=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}

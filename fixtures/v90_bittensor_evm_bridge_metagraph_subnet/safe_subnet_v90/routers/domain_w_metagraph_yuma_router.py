#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened router layer for Domain W (Metagraph & Yuma Consensus v2 Bond Integrity)."""
from __future__ import annotations

from sinks.domain_w_metagraph_yuma_sinks import (
    dispatch_active_uid_weights,
    dispatch_liquid_alpha_ema,
    dispatch_metagraph_sync,
    dispatch_metagraph_weights,
    dispatch_yuma_u16_shares,
)


def route_metagraph_sync(metagraph_ctl, netuid: int, current_block: int, metagraph_block: int) -> dict:
    return dispatch_metagraph_sync(metagraph_ctl, netuid, current_block, metagraph_block)


def route_metagraph_weights(metagraph_ctl, netuid: int, raw_scores: list) -> dict:
    return dispatch_metagraph_weights(metagraph_ctl, netuid, raw_scores)


def route_liquid_alpha_ema(yuma_ctl, netuid: int, alpha_low: int, alpha_high: int, prev_bond: int) -> dict:
    return dispatch_liquid_alpha_ema(yuma_ctl, netuid, alpha_low, alpha_high, prev_bond)


def route_active_uid_weights(metagraph_ctl, netuid: int, uid_scores: dict, active_mask: dict, hotkey_map: dict) -> dict:
    return dispatch_active_uid_weights(metagraph_ctl, netuid, uid_scores, active_mask, hotkey_map)


def route_yuma_u16_shares(yuma_ctl, netuid: int, raw_shares: list) -> dict:
    return dispatch_yuma_u16_shares(yuma_ctl, netuid, raw_shares)

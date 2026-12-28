#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened entrypoint layer for Domain W (Metagraph & Yuma Consensus v2 Bond Integrity)."""
from __future__ import annotations

from routers.domain_w_metagraph_yuma_router import (
    route_active_uid_weights,
    route_liquid_alpha_ema,
    route_metagraph_sync,
    route_metagraph_weights,
    route_yuma_u16_shares,
)


def handle_metagraph_sync(metagraph_ctl, netuid: int, current_block: int, metagraph_block: int) -> dict:
    return route_metagraph_sync(metagraph_ctl, netuid, current_block, metagraph_block)


def handle_metagraph_weights(metagraph_ctl, netuid: int, raw_scores: list) -> dict:
    return route_metagraph_weights(metagraph_ctl, netuid, raw_scores)


def handle_liquid_alpha_ema(yuma_ctl, netuid: int, alpha_low: int, alpha_high: int, prev_bond: int) -> dict:
    return route_liquid_alpha_ema(yuma_ctl, netuid, alpha_low, alpha_high, prev_bond)


def handle_active_uid_weights(metagraph_ctl, netuid: int, uid_scores: dict, active_mask: dict, hotkey_map: dict) -> dict:
    return route_active_uid_weights(metagraph_ctl, netuid, uid_scores, active_mask, hotkey_map)


def handle_yuma_u16_shares(yuma_ctl, netuid: int, raw_shares: list) -> dict:
    return route_yuma_u16_shares(yuma_ctl, netuid, raw_shares)

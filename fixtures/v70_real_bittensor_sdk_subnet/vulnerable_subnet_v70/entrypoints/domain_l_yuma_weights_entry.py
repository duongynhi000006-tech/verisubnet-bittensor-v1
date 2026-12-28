#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet validator/miner entrypoints (Real Yuma Consensus, Weight-Setting & Commit-Reveal v2/v3)."""
from __future__ import annotations

from routers import domain_l_yuma_weights_router

def handle_set_weights_yuma(subtensor, wallet, netuid: int, uids: list, weights: list) -> dict:
    return domain_l_yuma_weights_router.route_set_weights_yuma(subtensor, wallet, netuid, uids, weights)

def handle_commit_weights_crv3(subtensor, wallet, netuid: int, uids: list, weights: list, salt: list) -> dict:
    return domain_l_yuma_weights_router.route_commit_weights_crv3(subtensor, wallet, netuid, uids, weights, salt)

def handle_reveal_weights_tempo(subtensor, wallet, netuid: int, uids: list, weights: list, salt: list, commit_block: int, reveal_block: int) -> dict:
    return domain_l_yuma_weights_router.route_reveal_weights_tempo(subtensor, wallet, netuid, uids, weights, salt, commit_block, reveal_block)

def handle_root_set_weights_u16(subtensor, wallet, netuids: list, weights: list) -> dict:
    return domain_l_yuma_weights_router.route_root_set_weights_u16(subtensor, wallet, netuids, weights)

def handle_metagraph_vpermit_kappa(metagraph, netuid: int, kappa: int) -> dict:
    return domain_l_yuma_weights_router.route_metagraph_vpermit_kappa(metagraph, netuid, kappa)

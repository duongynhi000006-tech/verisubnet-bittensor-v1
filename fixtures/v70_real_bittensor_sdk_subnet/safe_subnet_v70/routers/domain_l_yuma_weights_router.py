#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet router layer (Real Yuma Consensus, Weight-Setting & Commit-Reveal v2/v3)."""
from __future__ import annotations

from guards import domain_l_yuma_weights_guards
from sinks import domain_l_yuma_weights_sinks

def route_set_weights_yuma(subtensor, wallet, netuid: int, uids: list, weights: list) -> dict:
    domain_l_yuma_weights_guards.verify_weights_policy_guard(subtensor, wallet, netuid, uids, weights)
    return domain_l_yuma_weights_sinks.dispatch_set_weights_yuma(subtensor, wallet, netuid, uids, weights)

def route_commit_weights_crv3(subtensor, wallet, netuid: int, uids: list, weights: list, salt: list) -> dict:
    domain_l_yuma_weights_guards.verify_commit_salt_guard(subtensor, wallet, netuid, uids, weights, salt)
    return domain_l_yuma_weights_sinks.dispatch_commit_weights_crv3(subtensor, wallet, netuid, uids, weights, salt)

def route_reveal_weights_tempo(subtensor, wallet, netuid: int, uids: list, weights: list, salt: list, commit_block: int, reveal_block: int) -> dict:
    domain_l_yuma_weights_guards.verify_reveal_window_guard(subtensor, wallet, netuid, uids, weights, salt, commit_block, reveal_block)
    return domain_l_yuma_weights_sinks.dispatch_reveal_weights_tempo(subtensor, wallet, netuid, uids, weights, salt, commit_block, reveal_block)

def route_root_set_weights_u16(subtensor, wallet, netuids: list, weights: list) -> dict:
    domain_l_yuma_weights_guards.verify_u16_weight_vector_guard(subtensor, wallet, netuids, weights)
    return domain_l_yuma_weights_sinks.dispatch_root_set_weights_u16(subtensor, wallet, netuids, weights)

def route_metagraph_vpermit_kappa(metagraph, netuid: int, kappa: int) -> dict:
    domain_l_yuma_weights_guards.verify_metagraph_vpermit_guard(metagraph, netuid, kappa)
    return domain_l_yuma_weights_sinks.dispatch_metagraph_vpermit_kappa(metagraph, netuid, kappa)

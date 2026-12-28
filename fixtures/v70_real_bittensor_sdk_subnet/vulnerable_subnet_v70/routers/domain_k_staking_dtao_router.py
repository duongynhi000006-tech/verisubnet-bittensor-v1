#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet router layer (Real Bittensor Staking, dTAO AMM & Delegation Extrinsics)."""
from __future__ import annotations

from sinks import domain_k_staking_dtao_sinks

def route_add_stake_dtao(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    return domain_k_staking_dtao_sinks.dispatch_add_stake_dtao(subtensor, wallet, netuid, hotkey_ss58, amount_rao)

def route_unstake_dtao_floor(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    return domain_k_staking_dtao_sinks.dispatch_unstake_dtao_floor(subtensor, wallet, netuid, hotkey_ss58, amount_rao)

def route_move_stake_cross_subnet(subtensor, wallet, origin_netuid: int, destination_netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    return domain_k_staking_dtao_sinks.dispatch_move_stake_cross_subnet(subtensor, wallet, origin_netuid, destination_netuid, hotkey_ss58, amount_rao)

def route_set_children_take_dag(subtensor, wallet, netuid: int, hotkey: str, children: list) -> dict:
    return domain_k_staking_dtao_sinks.dispatch_set_children_take_dag(subtensor, wallet, netuid, hotkey, children)

def route_root_register_claim(subtensor, wallet, hotkey: str, amount_rao: int) -> dict:
    return domain_k_staking_dtao_sinks.dispatch_root_register_claim(subtensor, wallet, hotkey, amount_rao)

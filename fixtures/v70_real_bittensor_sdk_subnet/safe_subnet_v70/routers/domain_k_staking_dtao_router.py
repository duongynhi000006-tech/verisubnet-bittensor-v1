#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet router layer (Real Bittensor Staking, dTAO AMM & Delegation Extrinsics)."""
from __future__ import annotations

from guards import domain_k_staking_dtao_guards
from sinks import domain_k_staking_dtao_sinks

def route_add_stake_dtao(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    domain_k_staking_dtao_guards.verify_add_stake_guard(subtensor, wallet, netuid, hotkey_ss58, amount_rao)
    return domain_k_staking_dtao_sinks.dispatch_add_stake_dtao(subtensor, wallet, netuid, hotkey_ss58, amount_rao)

def route_unstake_dtao_floor(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    domain_k_staking_dtao_guards.verify_unstake_authority(subtensor, wallet, netuid, hotkey_ss58, amount_rao)
    return domain_k_staking_dtao_sinks.dispatch_unstake_dtao_floor(subtensor, wallet, netuid, hotkey_ss58, amount_rao)

def route_move_stake_cross_subnet(subtensor, wallet, origin_netuid: int, destination_netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    domain_k_staking_dtao_guards.verify_coldkey_not_swapping(subtensor, wallet, origin_netuid, destination_netuid, hotkey_ss58, amount_rao)
    return domain_k_staking_dtao_sinks.dispatch_move_stake_cross_subnet(subtensor, wallet, origin_netuid, destination_netuid, hotkey_ss58, amount_rao)

def route_set_children_take_dag(subtensor, wallet, netuid: int, hotkey: str, children: list) -> dict:
    domain_k_staking_dtao_guards.verify_childkey_dag_guard(subtensor, wallet, netuid, hotkey, children)
    return domain_k_staking_dtao_sinks.dispatch_set_children_take_dag(subtensor, wallet, netuid, hotkey, children)

def route_root_register_claim(subtensor, wallet, hotkey: str, amount_rao: int) -> dict:
    domain_k_staking_dtao_guards.verify_root_claim_guard(subtensor, wallet, hotkey, amount_rao)
    return domain_k_staking_dtao_sinks.dispatch_root_register_claim(subtensor, wallet, hotkey, amount_rao)

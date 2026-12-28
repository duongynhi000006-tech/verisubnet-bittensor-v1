#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet validator/miner entrypoints (Real Bittensor Staking, dTAO AMM & Delegation Extrinsics)."""
from __future__ import annotations

from routers import domain_k_staking_dtao_router

def handle_add_stake_dtao(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    return domain_k_staking_dtao_router.route_add_stake_dtao(subtensor, wallet, netuid, hotkey_ss58, amount_rao)

def handle_unstake_dtao_floor(subtensor, wallet, netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    return domain_k_staking_dtao_router.route_unstake_dtao_floor(subtensor, wallet, netuid, hotkey_ss58, amount_rao)

def handle_move_stake_cross_subnet(subtensor, wallet, origin_netuid: int, destination_netuid: int, hotkey_ss58: str, amount_rao: int) -> dict:
    return domain_k_staking_dtao_router.route_move_stake_cross_subnet(subtensor, wallet, origin_netuid, destination_netuid, hotkey_ss58, amount_rao)

def handle_set_children_take_dag(subtensor, wallet, netuid: int, hotkey: str, children: list) -> dict:
    return domain_k_staking_dtao_router.route_set_children_take_dag(subtensor, wallet, netuid, hotkey, children)

def handle_root_register_claim(subtensor, wallet, hotkey: str, amount_rao: int) -> dict:
    return domain_k_staking_dtao_router.route_root_register_claim(subtensor, wallet, hotkey, amount_rao)

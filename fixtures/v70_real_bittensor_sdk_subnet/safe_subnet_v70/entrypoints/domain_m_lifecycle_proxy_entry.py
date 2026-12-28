#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet validator/miner entrypoints (Real Registration, Coldkey/Hotkey Lifecycle & Proxy/Multisig)."""
from __future__ import annotations

from routers import domain_m_lifecycle_proxy_router

def handle_coldkey_swap_timelock(subtensor, new_coldkey_ss58: str, delay_blocks: int) -> dict:
    return domain_m_lifecycle_proxy_router.route_coldkey_swap_timelock(subtensor, new_coldkey_ss58, delay_blocks)

def handle_burned_register_cap(subtensor, wallet, netuid: int, hotkey: str, burn_cost_rao: int, max_allowed_burn_rao: int) -> dict:
    return domain_m_lifecycle_proxy_router.route_burned_register_cap(subtensor, wallet, netuid, hotkey, burn_cost_rao, max_allowed_burn_rao)

def handle_proxy_announce_scope(subtensor, delegate: str, call_hash: str, delay: int) -> dict:
    return domain_m_lifecycle_proxy_router.route_proxy_announce_scope(subtensor, delegate, call_hash, delay)

def handle_utility_batch_atomic(subtensor, calls: list) -> dict:
    return domain_m_lifecycle_proxy_router.route_utility_batch_atomic(subtensor, calls)

def handle_subnet_dissolve_lock(subtensor, netuid: int, owner_coldkey: str, lock_cost_rao: int, max_lock_cost_rao: int) -> dict:
    return domain_m_lifecycle_proxy_router.route_subnet_dissolve_lock(subtensor, netuid, owner_coldkey, lock_cost_rao, max_lock_cost_rao)

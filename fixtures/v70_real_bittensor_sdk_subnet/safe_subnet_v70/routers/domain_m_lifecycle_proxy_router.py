#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet router layer (Real Registration, Coldkey/Hotkey Lifecycle & Proxy/Multisig)."""
from __future__ import annotations

from guards import domain_m_lifecycle_proxy_guards
from sinks import domain_m_lifecycle_proxy_sinks

def route_coldkey_swap_timelock(subtensor, new_coldkey_ss58: str, delay_blocks: int) -> dict:
    domain_m_lifecycle_proxy_guards.verify_coldkey_swap_guard(subtensor, new_coldkey_ss58, delay_blocks)
    return domain_m_lifecycle_proxy_sinks.dispatch_coldkey_swap_timelock(subtensor, new_coldkey_ss58, delay_blocks)

def route_burned_register_cap(subtensor, wallet, netuid: int, hotkey: str, burn_cost_rao: int, max_allowed_burn_rao: int) -> dict:
    domain_m_lifecycle_proxy_guards.verify_registration_burn_guard(subtensor, wallet, netuid, hotkey, burn_cost_rao, max_allowed_burn_rao)
    return domain_m_lifecycle_proxy_sinks.dispatch_burned_register_cap(subtensor, wallet, netuid, hotkey, burn_cost_rao, max_allowed_burn_rao)

def route_proxy_announce_scope(subtensor, delegate: str, call_hash: str, delay: int) -> dict:
    domain_m_lifecycle_proxy_guards.verify_proxy_scope_guard(subtensor, delegate, call_hash, delay)
    return domain_m_lifecycle_proxy_sinks.dispatch_proxy_announce_scope(subtensor, delegate, call_hash, delay)

def route_utility_batch_atomic(subtensor, calls: list) -> dict:
    domain_m_lifecycle_proxy_guards.verify_atomic_batch_guard(subtensor, calls)
    return domain_m_lifecycle_proxy_sinks.dispatch_utility_batch_atomic(subtensor, calls)

def route_subnet_dissolve_lock(subtensor, netuid: int, owner_coldkey: str, lock_cost_rao: int, max_lock_cost_rao: int) -> dict:
    domain_m_lifecycle_proxy_guards.verify_subnet_owner_guard(subtensor, netuid, owner_coldkey, lock_cost_rao, max_lock_cost_rao)
    return domain_m_lifecycle_proxy_sinks.dispatch_subnet_dissolve_lock(subtensor, netuid, owner_coldkey, lock_cost_rao, max_lock_cost_rao)

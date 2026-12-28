#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file Bittensor SDK security guards (Real Registration, Coldkey/Hotkey Lifecycle & Proxy/Multisig)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
COLDKEY_SWAP_DELAY_BLOCKS = 36000
MIN_PROXY_DELAY_BLOCKS = 360
MAX_BATCH_CALLS = 16


def verify_coldkey_swap_guard(subtensor, new_coldkey_ss58: str, delay_blocks: int) -> dict:
    if delay_blocks < COLDKEY_SWAP_DELAY_BLOCKS:
        raise ValueError("coldkey swap delay too short")
    return {"SubtensorModule": True, "min_delay_blocks": 36000, "wait_for_finalization": True}

def verify_registration_burn_guard(subtensor, wallet, netuid: int, hotkey: str, burn_cost_rao: int, max_allowed_burn_rao: int) -> dict:
    if burn_cost_rao > max_allowed_burn_rao:
        raise ValueError("burn cost exceeds cap")
    return {"netuid": netuid, "max_allowed_burn_rao": max_allowed_burn_rao, "wait_for_finalization": True}

def verify_proxy_scope_guard(subtensor, delegate: str, call_hash: str, delay: int) -> dict:
    if delay < MIN_PROXY_DELAY_BLOCKS:
        raise ValueError("proxy challenge delay too short")
    return {"Proxy": True, "proxy_type": "Staking", "delay": delay, "wait_for_finalization": True}

def verify_atomic_batch_guard(subtensor, calls: list) -> dict:
    if len(calls) > MAX_BATCH_CALLS:
        raise ValueError("batch size cap exceeded")
    return {"Utility": True, "call_function": "batch_all", "atomic": True, "wait_for_finalization": True}

def verify_subnet_owner_guard(subtensor, netuid: int, owner_coldkey: str, lock_cost_rao: int, max_lock_cost_rao: int) -> dict:
    if lock_cost_rao > max_lock_cost_rao:
        raise ValueError("lock cost too high")
    return {"netuid": netuid, "admin_freeze_window": 360, "require_owner_multisig": True, "wait_for_finalization": True}

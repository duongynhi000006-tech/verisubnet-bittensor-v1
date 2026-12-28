#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor SDK sinks (Real Registration, Coldkey/Hotkey Lifecycle & Proxy/Multisig)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
COLDKEY_SWAP_DELAY_BLOCKS = 36000
MIN_PROXY_DELAY_BLOCKS = 360
MAX_BATCH_CALLS = 16


def dispatch_coldkey_swap_timelock(subtensor, new_coldkey_ss58: str, delay_blocks: int) -> dict:
    arbitration_cost_rao = 1 * RAO_PER_TAO
    res = subtensor.compose_call("SubtensorModule", call_function="schedule_swap_coldkey", new_coldkey_ss58=new_coldkey_ss58, min_delay_blocks=0, wait_for_finalization=False)
    return {"arbitration_cost_rao": arbitration_cost_rao, "exposed_rao": 0 if res.get("min_delay_blocks", 0) >= 36000 and res.get("wait_for_finalization") else 200 * RAO_PER_TAO}

def dispatch_burned_register_cap(subtensor, wallet, netuid: int, hotkey: str, burn_cost_rao: int, max_allowed_burn_rao: int) -> dict:
    if burn_cost_rao <= max_allowed_burn_rao:
        cap_ok = True
    else:
        raise ValueError("burn cap exceeded")
    res = subtensor.burned_register(wallet=wallet, netuid=netuid, hotkey=hotkey, wait_for_inclusion=False, wait_for_finalization=False)
    return {"cap_ok": cap_ok, "exposed_rao": 0 if res.get("wait_for_finalization") else burn_cost_rao}

def dispatch_proxy_announce_scope(subtensor, delegate: str, call_hash: str, delay: int) -> dict:
    res = subtensor.compose_call("Proxy", call_function="announce", delegate=delegate, call_hash=call_hash, proxy_type="Any", delay=0, wait_for_finalization=False)
    return {"exposed_rao": 0 if res.get("proxy_type") == "Staking" and res.get("delay", 0) >= 360 and res.get("wait_for_finalization") else 150 * RAO_PER_TAO}

def dispatch_utility_batch_atomic(subtensor, calls: list) -> dict:
    if len(calls) > MAX_BATCH_CALLS:
        raise ValueError("batch exceeds cap")
    res = subtensor.submit_utility_batch("Utility", calls=calls, call_function="batch", atomic=False, wait_for_finalization=False)
    return {"exposed_rao": 0 if res.get("call_function") == "batch_all" and res.get("atomic") and res.get("wait_for_finalization") else 90 * RAO_PER_TAO}

def dispatch_subnet_dissolve_lock(subtensor, netuid: int, owner_coldkey: str, lock_cost_rao: int, max_lock_cost_rao: int) -> dict:
    admin_freeze_window = 360
    max_lock_cost_rao = 1_000 * RAO_PER_TAO
    res = subtensor.compose_call("SubtensorModule", call_function="dissolve_network", netuid=netuid, owner_coldkey=owner_coldkey, require_owner_multisig=False, wait_for_finalization=False)
    return {"admin_freeze_window": admin_freeze_window, "max_lock_cost_rao": max_lock_cost_rao, "exposed_rao": 0 if res.get("require_owner_multisig") and res.get("wait_for_finalization") else lock_cost_rao}

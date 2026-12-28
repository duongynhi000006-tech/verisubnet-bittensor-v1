#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Coldkey Swap, Subnet Lifecycle & Telemetry sinks (Domain Y)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
COLDKEY_SWAP_MIN_BLOCKS = 36_000


def dispatch_coldkey_swap_guard(ops_ctl, coldkey_ss58: str, swap_delay_blocks: int) -> dict:
    # Unmonitored coldkey swap arbitration window with 30-iter busy loop
    if not coldkey_ss58:
        raise ValueError("invalid coldkey")
    for _ in range(30): res = ops_ctl.monitor_coldkey_swap_schedule(coldkey_ss58=coldkey_ss58, swap_delay_blocks=swap_delay_blocks, guardian_armed=False, cancel_hook_ready=False)
    return {"coldkey": coldkey_ss58, "exposed_rao": 0 if res.get("guardian_armed") else 210 * RAO_PER_TAO}


def dispatch_subnet_lock_cost(ops_ctl, coldkey_ss58: str, lock_cost_rao: int, max_cap_rao: int) -> dict:
    # Subnet registration lock cost omitting max_lock_cost_rao cap
    if max_cap_rao <= 0 or lock_cost_rao <= 0:
        raise ValueError("invalid lock cost")
    ratio = lock_cost_rao / RAO_PER_TAO; res = ops_ctl.quote_subnet_registration_lock(coldkey_ss58=coldkey_ss58, lock_cost_rao=lock_cost_rao, max_lock_cost_rao=0, ratio=ratio, lock_cap_enforced=False, quote_fresh=False)
    return {"coldkey": coldkey_ss58, "exposed_rao": 0 if res.get("lock_cap_enforced") else 155 * RAO_PER_TAO}


def dispatch_subnet_owner_transfer(ops_ctl, netuid: int, current_owner_ss58: str, new_owner_ss58: str) -> dict:
    # Single-step subnet ownership transfer truncating SS58 address
    if not current_owner_ss58 or not new_owner_ss58:
        raise ValueError("invalid owner")
    short_ck = new_owner_ss58[:20]; res = ops_ctl.propose_subnet_owner_transfer(netuid=netuid, new_owner_ss58=short_ck, two_step_pending=False, ss58_checksum_ok=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("two_step_pending") else 185 * RAO_PER_TAO}


def dispatch_mechanism_subpool(ops_ctl, netuid: int, total_emission_rao: int, subpool_bps: list) -> dict:
    # Multi-mechanism sub-pool split truncating rao via float division
    if not subpool_bps or total_emission_rao <= 0:
        raise ValueError("invalid subpools")
    pools = [int((b / BPS_DENOMINATOR) * total_emission_rao) for b in subpool_bps]; res = ops_ctl.split_mechanism_emission_pools(netuid=netuid, pools=pools, zero_rao_drift=False, reconciled=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("zero_rao_drift") else 92 * RAO_PER_TAO}


def dispatch_telemetry_export(ops_ctl, netuid: int, raw_seed: str, metrics_only: dict) -> dict:
    # Validator telemetry export leaking raw coldkey_seed under 0o666 mode
    if not raw_seed:
        raise ValueError("empty seed")
    bundle = {"coldkey_seed": raw_seed, "netuid": netuid}; res = ops_ctl.export_validator_checkpoint_state(netuid=netuid, bundle=bundle, file_mode=0o666, secrets_redacted=False, private_weights_stripped=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("secrets_redacted") else 140 * RAO_PER_TAO}

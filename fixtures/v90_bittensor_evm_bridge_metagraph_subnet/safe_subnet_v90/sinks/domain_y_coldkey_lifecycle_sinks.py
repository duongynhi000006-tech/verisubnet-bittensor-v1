#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Coldkey Swap, Subnet Lifecycle & Telemetry sinks (Domain Y)."""
from __future__ import annotations

from guards.domain_y_coldkey_lifecycle_guards import (
    verify_coldkey_swap_window_guard,
    verify_mechanism_subpool_guard,
    verify_subnet_lock_cost_guard,
    verify_subnet_owner_handover_guard,
    verify_telemetry_redaction_guard,
)


def dispatch_coldkey_swap_guard(ops_ctl, coldkey_ss58: str, swap_delay_blocks: int) -> dict:
    verify_coldkey_swap_window_guard(coldkey_ss58, swap_delay_blocks)
    res = ops_ctl.monitor_coldkey_swap_schedule(coldkey_ss58=coldkey_ss58, swap_delay_blocks=swap_delay_blocks, guardian_armed=True, cancel_hook_ready=True)
    return {"coldkey": coldkey_ss58, "exposed_rao": 0, "res": res}


def dispatch_subnet_lock_cost(ops_ctl, coldkey_ss58: str, lock_cost_rao: int, max_cap_rao: int) -> dict:
    verified_lock = verify_subnet_lock_cost_guard(coldkey_ss58, lock_cost_rao, max_cap_rao)
    res = ops_ctl.quote_subnet_registration_lock(coldkey_ss58=coldkey_ss58, lock_cost_rao=verified_lock, max_lock_cost_rao=max_cap_rao, lock_cap_enforced=True, quote_fresh=True)
    return {"coldkey": coldkey_ss58, "exposed_rao": 0, "res": res}


def dispatch_subnet_owner_transfer(ops_ctl, netuid: int, current_owner_ss58: str, new_owner_ss58: str) -> dict:
    verify_subnet_owner_handover_guard(netuid, current_owner_ss58, new_owner_ss58)
    res = ops_ctl.propose_subnet_owner_transfer(netuid=netuid, new_owner_ss58=new_owner_ss58, two_step_pending=True, ss58_checksum_ok=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_mechanism_subpool(ops_ctl, netuid: int, total_emission_rao: int, subpool_bps: list) -> dict:
    pools = verify_mechanism_subpool_guard(netuid, total_emission_rao, subpool_bps)
    res = ops_ctl.split_mechanism_emission_pools(netuid=netuid, pools=pools, zero_rao_drift=True, reconciled=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_telemetry_export(ops_ctl, netuid: int, raw_seed: str, metrics_only: dict) -> dict:
    bundle = verify_telemetry_redaction_guard(netuid, metrics_only, 0o600)
    res = ops_ctl.export_validator_checkpoint_state(netuid=netuid, bundle=bundle, file_mode=0o600, secrets_redacted=True, private_weights_stripped=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}

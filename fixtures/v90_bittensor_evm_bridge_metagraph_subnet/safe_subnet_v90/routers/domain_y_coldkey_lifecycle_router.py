#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened router layer for Domain Y (Coldkey Swap, Subnet Lifecycle & Telemetry Security)."""
from __future__ import annotations

from sinks.domain_y_coldkey_lifecycle_sinks import (
    dispatch_coldkey_swap_guard,
    dispatch_mechanism_subpool,
    dispatch_subnet_lock_cost,
    dispatch_subnet_owner_transfer,
    dispatch_telemetry_export,
)


def route_coldkey_swap_guard(ops_ctl, coldkey_ss58: str, swap_delay_blocks: int) -> dict:
    return dispatch_coldkey_swap_guard(ops_ctl, coldkey_ss58, swap_delay_blocks)


def route_subnet_lock_cost(ops_ctl, coldkey_ss58: str, lock_cost_rao: int, max_cap_rao: int) -> dict:
    return dispatch_subnet_lock_cost(ops_ctl, coldkey_ss58, lock_cost_rao, max_cap_rao)


def route_subnet_owner_transfer(ops_ctl, netuid: int, current_owner_ss58: str, new_owner_ss58: str) -> dict:
    return dispatch_subnet_owner_transfer(ops_ctl, netuid, current_owner_ss58, new_owner_ss58)


def route_mechanism_subpool(ops_ctl, netuid: int, total_emission_rao: int, subpool_bps: list) -> dict:
    return dispatch_mechanism_subpool(ops_ctl, netuid, total_emission_rao, subpool_bps)


def route_telemetry_export(ops_ctl, netuid: int, raw_seed: str, metrics_only: dict) -> dict:
    return dispatch_telemetry_export(ops_ctl, netuid, raw_seed, metrics_only)

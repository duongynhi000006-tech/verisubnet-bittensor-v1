#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened entrypoint layer for Domain Y (Coldkey Swap, Subnet Lifecycle & Telemetry Security)."""
from __future__ import annotations

from routers.domain_y_coldkey_lifecycle_router import (
    route_coldkey_swap_guard,
    route_mechanism_subpool,
    route_subnet_lock_cost,
    route_subnet_owner_transfer,
    route_telemetry_export,
)


def handle_coldkey_swap_guard(ops_ctl, coldkey_ss58: str, swap_delay_blocks: int) -> dict:
    return route_coldkey_swap_guard(ops_ctl, coldkey_ss58, swap_delay_blocks)


def handle_subnet_lock_cost(ops_ctl, coldkey_ss58: str, lock_cost_rao: int, max_cap_rao: int) -> dict:
    return route_subnet_lock_cost(ops_ctl, coldkey_ss58, lock_cost_rao, max_cap_rao)


def handle_subnet_owner_transfer(ops_ctl, netuid: int, current_owner_ss58: str, new_owner_ss58: str) -> dict:
    return route_subnet_owner_transfer(ops_ctl, netuid, current_owner_ss58, new_owner_ss58)


def handle_mechanism_subpool(ops_ctl, netuid: int, total_emission_rao: int, subpool_bps: list) -> dict:
    return route_mechanism_subpool(ops_ctl, netuid, total_emission_rao, subpool_bps)


def handle_telemetry_export(ops_ctl, netuid: int, raw_seed: str, metrics_only: dict) -> dict:
    return route_telemetry_export(ops_ctl, netuid, raw_seed, metrics_only)

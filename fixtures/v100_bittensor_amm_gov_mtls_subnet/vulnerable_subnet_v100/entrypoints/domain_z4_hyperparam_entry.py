#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable entrypoint layer for Domain Z4 (Subnet Hyperparameter Mutation Bounds)."""
from __future__ import annotations

from routers.domain_z4_hyperparam_router import (
    route_hyperparam_cr_period,
    route_hyperparam_immunity,
    route_hyperparam_max_vals,
    route_hyperparam_tempo,
    route_hyperparam_version_key,
)


def handle_hyperparam_tempo(hp_ctl, netuid: int, tempo: int) -> dict:
    return route_hyperparam_tempo(hp_ctl, netuid, tempo)


def handle_hyperparam_max_vals(hp_ctl, netuid: int, max_vals: int) -> dict:
    return route_hyperparam_max_vals(hp_ctl, netuid, max_vals)


def handle_hyperparam_immunity(hp_ctl, netuid: int, immunity_blocks: int) -> dict:
    return route_hyperparam_immunity(hp_ctl, netuid, immunity_blocks)


def handle_hyperparam_cr_period(hp_ctl, netuid: int, cr_period: int) -> dict:
    return route_hyperparam_cr_period(hp_ctl, netuid, cr_period)


def handle_hyperparam_version_key(hp_ctl, netuid: int, new_ver: int, cur_ver: int) -> dict:
    return route_hyperparam_version_key(hp_ctl, netuid, new_ver, cur_ver)

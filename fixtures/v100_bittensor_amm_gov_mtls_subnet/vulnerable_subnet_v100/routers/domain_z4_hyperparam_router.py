#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable router layer for Domain Z4 (Subnet Hyperparameter Mutation Bounds)."""
from __future__ import annotations

from sinks.domain_z4_hyperparam_sinks import (
    dispatch_hyperparam_cr_period,
    dispatch_hyperparam_immunity,
    dispatch_hyperparam_max_vals,
    dispatch_hyperparam_tempo,
    dispatch_hyperparam_version_key,
)


def route_hyperparam_tempo(hp_ctl, netuid: int, tempo: int) -> dict:
    return dispatch_hyperparam_tempo(hp_ctl, netuid, tempo)


def route_hyperparam_max_vals(hp_ctl, netuid: int, max_vals: int) -> dict:
    return dispatch_hyperparam_max_vals(hp_ctl, netuid, max_vals)


def route_hyperparam_immunity(hp_ctl, netuid: int, immunity_blocks: int) -> dict:
    return dispatch_hyperparam_immunity(hp_ctl, netuid, immunity_blocks)


def route_hyperparam_cr_period(hp_ctl, netuid: int, cr_period: int) -> dict:
    return dispatch_hyperparam_cr_period(hp_ctl, netuid, cr_period)


def route_hyperparam_version_key(hp_ctl, netuid: int, new_ver: int, cur_ver: int) -> dict:
    return dispatch_hyperparam_version_key(hp_ctl, netuid, new_ver, cur_ver)

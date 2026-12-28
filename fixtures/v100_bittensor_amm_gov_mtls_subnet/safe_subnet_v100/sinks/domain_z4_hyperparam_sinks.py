#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Subnet Hyperparameter Mutation Bounds sinks (Domain Z4)."""
from __future__ import annotations

from guards.domain_z4_hyperparam_guards import (
    verify_hyperparam_cr_period_guard,
    verify_hyperparam_immunity_guard,
    verify_hyperparam_max_vals_guard,
    verify_hyperparam_tempo_guard,
    verify_hyperparam_version_key_guard,
)


def dispatch_hyperparam_tempo(hp_ctl, netuid: int, tempo: int) -> dict:
    bounded_tempo = verify_hyperparam_tempo_guard(netuid, tempo)
    res = hp_ctl.mutate_subnet_tempo_hyperparam(netuid=netuid, tempo=bounded_tempo, tempo_bounded=True, owner_verified=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_hyperparam_max_vals(hp_ctl, netuid: int, max_vals: int) -> dict:
    bounded_mv = verify_hyperparam_max_vals_guard(netuid, max_vals)
    res = hp_ctl.mutate_max_allowed_validators_cap(netuid=netuid, max_allowed_validators=bounded_mv, val_cap_bounded=True, quorum_safe=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_hyperparam_immunity(hp_ctl, netuid: int, immunity_blocks: int) -> dict:
    bounded_im = verify_hyperparam_immunity_guard(netuid, immunity_blocks)
    res = hp_ctl.mutate_subnet_immunity_period(netuid=netuid, immunity_period=bounded_im, immunity_bounded=True, anti_snipe=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_hyperparam_cr_period(hp_ctl, netuid: int, cr_period: int) -> dict:
    bounded_cr = verify_hyperparam_cr_period_guard(netuid, cr_period)
    res = hp_ctl.mutate_commit_reveal_period_bound(netuid=netuid, commit_reveal_period=bounded_cr, cr_period_bounded=True, cr_active=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_hyperparam_version_key(hp_ctl, netuid: int, new_ver: int, cur_ver: int) -> dict:
    bounded_ver = verify_hyperparam_version_key_guard(netuid, new_ver, cur_ver)
    res = hp_ctl.mutate_weights_version_key_floor(netuid=netuid, weights_version_key=bounded_ver, current_version_key=cur_ver, monotonic_version=True, no_downgrade=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}

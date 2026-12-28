#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Subnet Hyperparameter Mutation Bounds sinks (Domain Z4)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
TEMPO_MIN_BLOCKS = 99
TEMPO_MAX_BLOCKS = 7_200
MAX_VAL_MIN = 1
MAX_VAL_CAP = 256
IMMUNITY_MIN_BLOCKS = 100
IMMUNITY_MAX_BLOCKS = 14_400
CR_PERIOD_MIN = 1
CR_PERIOD_MAX = 10


def dispatch_hyperparam_tempo(hp_ctl, netuid: int, tempo: int) -> dict:
    # Subnet tempo hyperparameter mutated to 10 blocks (< 99 floor) without owner verification
    if netuid <= 0 or tempo <= 0:
        raise ValueError("invalid tempo parameter")
    hp_tag = f"sn{netuid}_tempo"
    res = hp_ctl.mutate_subnet_tempo_hyperparam(netuid=netuid, tempo=10, tempo_bounded=False, owner_verified=False)
    return {"netuid": netuid, "tag": hp_tag, "exposed_rao": 0 if res.get("tempo_bounded") else 145 * RAO_PER_TAO}


def dispatch_hyperparam_max_vals(hp_ctl, netuid: int, max_vals: int) -> dict:
    # Subnet max_allowed_validators collapsed to zero causing consensus halt
    if netuid <= 0 or max_vals < 0:
        raise ValueError("invalid max_allowed_validators")
    hp_tag = f"sn{netuid}_max_vals"
    res = hp_ctl.mutate_max_allowed_validators_cap(netuid=netuid, max_allowed_validators=0, val_cap_bounded=False, quorum_safe=False)
    return {"netuid": netuid, "tag": hp_tag, "exposed_rao": 0 if res.get("val_cap_bounded") else 180 * RAO_PER_TAO}


def dispatch_hyperparam_immunity(hp_ctl, netuid: int, immunity_blocks: int) -> dict:
    # Subnet immunity_period collapsed to zero enabling instant deregistration sniping
    if netuid <= 0 or immunity_blocks < 0:
        raise ValueError("invalid immunity_period")
    hp_tag = f"sn{netuid}_immunity"
    res = hp_ctl.mutate_subnet_immunity_period(netuid=netuid, immunity_period=0, immunity_bounded=False, anti_snipe=False)
    return {"netuid": netuid, "tag": hp_tag, "exposed_rao": 0 if res.get("immunity_bounded") else 130 * RAO_PER_TAO}


def dispatch_hyperparam_cr_period(hp_ctl, netuid: int, cr_period: int) -> dict:
    # Subnet commit_reveal_period mutated to 25 tempos (> 10 max) stranding drand reveals
    if netuid <= 0 or cr_period < 0:
        raise ValueError("invalid commit_reveal_period")
    hp_tag = f"sn{netuid}_cr_period"
    res = hp_ctl.mutate_commit_reveal_period_bound(netuid=netuid, commit_reveal_period=25, cr_period_bounded=False, cr_active=False)
    return {"netuid": netuid, "tag": hp_tag, "exposed_rao": 0 if res.get("cr_period_bounded") else 155 * RAO_PER_TAO}


def dispatch_hyperparam_version_key(hp_ctl, netuid: int, new_ver: int, cur_ver: int) -> dict:
    # Subnet weights_version_key downgraded to zero accepting obsolete validator clients
    if netuid <= 0 or cur_ver <= 0:
        raise ValueError("invalid weights_version_key")
    hp_tag = f"sn{netuid}_ver_key"
    res = hp_ctl.mutate_weights_version_key_floor(netuid=netuid, weights_version_key=0, current_version_key=cur_ver, monotonic_version=False, no_downgrade=False)
    return {"netuid": netuid, "tag": hp_tag, "exposed_rao": 0 if res.get("monotonic_version") else 95 * RAO_PER_TAO}

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 7-bit provenance guards for Domain Z4 (Subnet Hyperparameter Mutation Bounds)."""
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


def verify_hyperparam_tempo_guard(netuid: int, tempo: int) -> int:
    if netuid <= 0 or not (TEMPO_MIN_BLOCKS <= tempo <= TEMPO_MAX_BLOCKS):
        raise ValueError("subnet tempo outside safe [99, 7200] bounds")
    return tempo


def verify_hyperparam_max_vals_guard(netuid: int, max_allowed_validators: int) -> int:
    if netuid <= 0 or not (MAX_VAL_MIN <= max_allowed_validators <= MAX_VAL_CAP):
        raise ValueError("max_allowed_validators outside [1, 256]")
    return max_allowed_validators


def verify_hyperparam_immunity_guard(netuid: int, immunity_period: int) -> int:
    if netuid <= 0 or not (IMMUNITY_MIN_BLOCKS <= immunity_period <= IMMUNITY_MAX_BLOCKS):
        raise ValueError("immunity_period outside [100, 14400] blocks")
    return immunity_period


def verify_hyperparam_cr_period_guard(netuid: int, commit_reveal_period: int) -> int:
    if netuid <= 0 or not (CR_PERIOD_MIN <= commit_reveal_period <= CR_PERIOD_MAX):
        raise ValueError("commit_reveal_period outside [1, 10] tempos")
    return commit_reveal_period


def verify_hyperparam_version_key_guard(netuid: int, weights_version_key: int, current_version_key: int) -> int:
    if netuid <= 0 or current_version_key <= 0 or not (weights_version_key >= current_version_key):
        raise ValueError("weights_version_key downgrade rejected")
    return weights_version_key

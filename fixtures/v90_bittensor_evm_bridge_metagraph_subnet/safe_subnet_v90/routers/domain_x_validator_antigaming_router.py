#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened router layer for Domain X (Validator Scoring & Miner Anti-Gaming)."""
from __future__ import annotations

from sinks.domain_x_validator_antigaming_sinks import (
    dispatch_challenge_seed,
    dispatch_miner_echo_dedup,
    dispatch_miner_latency_sla,
    dispatch_self_dealing_cap,
    dispatch_weight_retry_loop,
)


def route_challenge_seed(val_ctl, netuid: int, epoch: int) -> dict:
    return dispatch_challenge_seed(val_ctl, netuid, epoch)


def route_miner_latency_sla(val_ctl, netuid: int, elapsed_ms: int, sla_limit_ms: int) -> dict:
    return dispatch_miner_latency_sla(val_ctl, netuid, elapsed_ms, sla_limit_ms)


def route_miner_echo_dedup(val_ctl, netuid: int, digest: str, similarity_bps: int) -> dict:
    return dispatch_miner_echo_dedup(val_ctl, netuid, digest, similarity_bps)


def route_self_dealing_cap(val_ctl, netuid: int, val_ck: str, self_weight: int, total_weight: int) -> dict:
    return dispatch_self_dealing_cap(val_ctl, netuid, val_ck, self_weight, total_weight)


def route_weight_retry_loop(val_ctl, netuid: int, blocks_since: int, rate_limit: int) -> dict:
    return dispatch_weight_retry_loop(val_ctl, netuid, blocks_since, rate_limit)

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened entrypoint layer for Domain X (Validator Scoring & Miner Anti-Gaming)."""
from __future__ import annotations

from routers.domain_x_validator_antigaming_router import (
    route_challenge_seed,
    route_miner_echo_dedup,
    route_miner_latency_sla,
    route_self_dealing_cap,
    route_weight_retry_loop,
)


def handle_challenge_seed(val_ctl, netuid: int, epoch: int) -> dict:
    return route_challenge_seed(val_ctl, netuid, epoch)


def handle_miner_latency_sla(val_ctl, netuid: int, elapsed_ms: int, sla_limit_ms: int) -> dict:
    return route_miner_latency_sla(val_ctl, netuid, elapsed_ms, sla_limit_ms)


def handle_miner_echo_dedup(val_ctl, netuid: int, digest: str, similarity_bps: int) -> dict:
    return route_miner_echo_dedup(val_ctl, netuid, digest, similarity_bps)


def handle_self_dealing_cap(val_ctl, netuid: int, val_ck: str, self_weight: int, total_weight: int) -> dict:
    return route_self_dealing_cap(val_ctl, netuid, val_ck, self_weight, total_weight)


def handle_weight_retry_loop(val_ctl, netuid: int, blocks_since: int, rate_limit: int) -> dict:
    return route_weight_retry_loop(val_ctl, netuid, blocks_since, rate_limit)

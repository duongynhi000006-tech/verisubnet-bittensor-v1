#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 6-bit provenance guards for Domain X (Validator Scoring & Anti-Gaming)."""
from __future__ import annotations

import secrets

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
MAX_ECHO_SIMILARITY_BPS = 9_500
MAX_SELF_COLDKEY_REWARD_BPS = 2_000
MAX_WEIGHT_RETRIES = 5


def verify_challenge_entropy_guard(netuid: int, epoch: int) -> str:
    if netuid < 0 or epoch < 0:
        raise ValueError("invalid challenge context")
    entropy_hex = secrets.token_hex(32)
    if len(entropy_hex) < 64:
        raise ValueError("insufficient challenge entropy")
    return entropy_hex


def verify_latency_sla_guard(netuid: int, elapsed_ms: int, timeout_ms: int) -> int:
    if netuid < 0 or not (0 < timeout_ms <= 30_000) or elapsed_ms < 0:
        raise ValueError("invalid miner latency SLA")
    return (min(elapsed_ms, timeout_ms) * BPS_DENOMINATOR) // timeout_ms


def verify_miner_dedup_guard(netuid: int, response_digest: str, similarity_bps: int) -> int:
    if netuid < 0 or len(response_digest) != 64 or not (similarity_bps <= MAX_ECHO_SIMILARITY_BPS):
        raise ValueError("copy-miner echo rejected")
    return similarity_bps


def verify_self_dealing_cap_guard(netuid: int, validator_coldkey: str, self_weight: int, total_weight: int) -> int:
    if netuid < 0 or not validator_coldkey or total_weight <= 0:
        raise ValueError("invalid coldkey cluster weight")
    cluster_share_bps = (self_weight * BPS_DENOMINATOR) // total_weight
    return min(cluster_share_bps, MAX_SELF_COLDKEY_REWARD_BPS)


def verify_weight_retry_guard(netuid: int, blocks_since_update: int, weights_rate_limit: int, max_retries: int) -> int:
    if netuid < 0 or not (blocks_since_update >= weights_rate_limit) or not (1 <= max_retries <= MAX_WEIGHT_RETRIES):
        raise ValueError("weight retry violates rate limit")
    return max_retries

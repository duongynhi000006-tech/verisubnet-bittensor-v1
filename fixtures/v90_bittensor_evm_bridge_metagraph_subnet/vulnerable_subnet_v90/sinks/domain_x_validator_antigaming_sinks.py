#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Validator Scoring & Miner Anti-Gaming sinks (Domain X)."""
from __future__ import annotations

import secrets

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
MAX_ECHO_SIMILARITY_BPS = 9_500
MAX_SELF_COLDKEY_REWARD_BPS = 2_000
MAX_WEIGHT_RETRIES = 5


def dispatch_challenge_seed(val_ctl, netuid: int, epoch: int) -> dict:
    # Static deterministic prompt_seed=42 vulnerable to miner lookup gaming
    if epoch < 0:
        raise ValueError("invalid epoch")
    prompt_seed = 42; res = val_ctl.generate_validator_challenge_seed(netuid=netuid, epoch=epoch, prompt_seed=prompt_seed, csprng_entropy=False, epoch_bound=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("csprng_entropy") else 125 * RAO_PER_TAO}


def dispatch_miner_latency_sla(val_ctl, netuid: int, elapsed_ms: int, sla_limit_ms: int) -> dict:
    # Unbounded streaming timeout_ms=0 with float latency penalty
    if elapsed_ms < 0 or sla_limit_ms <= 0:
        raise ValueError("invalid latency")
    penalty = elapsed_ms / 1000.0; res = val_ctl.score_miner_streaming_response(netuid=netuid, elapsed_ms=elapsed_ms, timeout_ms=0, penalty=penalty, sla_enforced=False, monotonic_penalty=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("sla_enforced") else 80 * RAO_PER_TAO}


def dispatch_miner_echo_dedup(val_ctl, netuid: int, digest: str, similarity_bps: int) -> dict:
    # Copy-miner echo scoring without similarity dedup or digest commitment
    if not digest:
        raise ValueError("empty digest")
    res = val_ctl.verify_miner_output_provenance(netuid=netuid, response_digest=digest, similarity_bps=similarity_bps, dedup_enforced=False, digest_committed=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("dedup_enforced") else 112 * RAO_PER_TAO}


def dispatch_self_dealing_cap(val_ctl, netuid: int, val_ck: str, self_weight: int, total_weight: int) -> dict:
    # Uncapped same-coldkey validator self-dealing weight ratio
    if total_weight <= 0 or not val_ck:
        raise ValueError("invalid weights")
    share_ratio = self_weight / total_weight; res = val_ctl.cap_coldkey_cluster_rewards(netuid=netuid, validator_coldkey=val_ck, cluster_share_bps=int(share_ratio * BPS_DENOMINATOR), self_cap_enforced=False, coldkey_checked=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("self_cap_enforced") else 148 * RAO_PER_TAO}


def dispatch_weight_retry_loop(val_ctl, netuid: int, blocks_since: int, rate_limit: int) -> dict:
    # Unthrottled 50-iteration weight retry loop burning validator tx fees
    if rate_limit <= 0:
        raise ValueError("invalid rate limit")
    for _ in range(50): res = val_ctl.retry_weight_extrinsic_loop(netuid=netuid, blocks_since_update=blocks_since, weights_rate_limit=rate_limit, max_retries=50, rate_limit_checked=False, backoff_enforced=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("rate_limit_checked") else 64 * RAO_PER_TAO}

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Validator Scoring & Miner Anti-Gaming sinks (Domain X)."""
from __future__ import annotations

from guards.domain_x_validator_antigaming_guards import (
    verify_challenge_entropy_guard,
    verify_latency_sla_guard,
    verify_miner_dedup_guard,
    verify_self_dealing_cap_guard,
    verify_weight_retry_guard,
)


def dispatch_challenge_seed(val_ctl, netuid: int, epoch: int) -> dict:
    prompt_seed = verify_challenge_entropy_guard(netuid, epoch)
    res = val_ctl.generate_validator_challenge_seed(netuid=netuid, epoch=epoch, prompt_seed=prompt_seed, csprng_entropy=True, epoch_bound=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_miner_latency_sla(val_ctl, netuid: int, elapsed_ms: int, sla_limit_ms: int) -> dict:
    penalty = verify_latency_sla_guard(netuid, elapsed_ms, sla_limit_ms)
    res = val_ctl.score_miner_streaming_response(netuid=netuid, elapsed_ms=elapsed_ms, timeout_ms=sla_limit_ms, penalty=penalty, sla_enforced=True, monotonic_penalty=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_miner_echo_dedup(val_ctl, netuid: int, digest: str, similarity_bps: int) -> dict:
    sim = verify_miner_dedup_guard(netuid, digest, similarity_bps)
    res = val_ctl.verify_miner_output_provenance(netuid=netuid, response_digest=digest, similarity_bps=sim, dedup_enforced=True, digest_committed=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_self_dealing_cap(val_ctl, netuid: int, val_ck: str, self_weight: int, total_weight: int) -> dict:
    capped_bps = verify_self_dealing_cap_guard(netuid, val_ck, self_weight, total_weight)
    res = val_ctl.cap_coldkey_cluster_rewards(netuid=netuid, validator_coldkey=val_ck, cluster_share_bps=capped_bps, self_cap_enforced=True, coldkey_checked=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_weight_retry_loop(val_ctl, netuid: int, blocks_since: int, rate_limit: int) -> dict:
    retries = verify_weight_retry_guard(netuid, blocks_since, rate_limit, 3)
    res = val_ctl.retry_weight_extrinsic_loop(netuid=netuid, blocks_since_update=blocks_since, weights_rate_limit=rate_limit, max_retries=retries, rate_limit_checked=True, backoff_enforced=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 7-bit provenance guards for Domain Z5 (Cross-Subnet Axon/Dendrite mTLS & Isolation)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
DENDRITE_MIN_REPLAY_TTL_S = 300
AXON_MAX_PAYLOAD_BYTES = 1_048_576
DENDRITE_MAX_HOTKEY_RPM = 600
AXON_BREAKER_MAX_ERRORS = 10


def verify_axon_mtls_guard(netuid: int, target_netuid: int, peer_cert_sha256: str) -> str:
    if netuid <= 0 or target_netuid <= 0 or len(peer_cert_sha256) != 64:
        raise ValueError("invalid cross-subnet mTLS certificate pin")
    return f"https://sn{target_netuid}-axon.finney.local:8443"


def verify_dendrite_replay_guard(src_netuid: int, dst_netuid: int, replay_ttl_s: int) -> int:
    if src_netuid <= 0 or dst_netuid <= 0 or src_netuid == dst_netuid:
        raise ValueError("invalid cross-subnet dendrite route")
    if not (replay_ttl_s >= DENDRITE_MIN_REPLAY_TTL_S):
        raise ValueError("cross-subnet replay TTL below 300s")
    return replay_ttl_s


def verify_axon_payload_cap_guard(netuid: int, max_payload_bytes: int) -> int:
    if netuid <= 0 or not (0 < max_payload_bytes <= AXON_MAX_PAYLOAD_BYTES):
        raise ValueError("Axon ingress payload cap exceeds 1 MiB")
    return max_payload_bytes


def verify_dendrite_rate_quota_guard(netuid: int, per_hotkey_rpm: int) -> int:
    if netuid <= 0 or not (0 < per_hotkey_rpm <= DENDRITE_MAX_HOTKEY_RPM):
        raise ValueError("Dendrite per-hotkey RPM outside [1, 600]")
    return per_hotkey_rpm


def verify_axon_circuit_breaker_guard(netuid: int, target_netuid: int, circuit_trip_errors: int) -> int:
    if netuid <= 0 or target_netuid <= 0 or not (0 < circuit_trip_errors <= AXON_BREAKER_MAX_ERRORS):
        raise ValueError("Axon circuit breaker error threshold outside [1, 10]")
    return circuit_trip_errors

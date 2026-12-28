#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Cross-Subnet Axon/Dendrite mTLS, Replay & DoS Isolation sinks (Domain Z5)."""
from __future__ import annotations

from guards.domain_z5_axon_mtls_guards import (
    verify_axon_circuit_breaker_guard,
    verify_axon_mtls_guard,
    verify_axon_payload_cap_guard,
    verify_dendrite_rate_quota_guard,
    verify_dendrite_replay_guard,
)


def dispatch_axon_mtls_channel(net_ctl, netuid: int, target_netuid: int, peer_cert_sha256: str) -> dict:
    axon_endpoint = verify_axon_mtls_guard(netuid, target_netuid, peer_cert_sha256)
    res = net_ctl.open_cross_subnet_axon_mtls(netuid=netuid, target_netuid=target_netuid, axon_endpoint=axon_endpoint, cert_pin_sha256=peer_cert_sha256, tls_min_version="TLSv1.3", mtls_enabled=True, verify_peer_cert=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_dendrite_replay_nonce(net_ctl, src_netuid: int, dst_netuid: int, ttl_s: int) -> dict:
    bounded_ttl = verify_dendrite_replay_guard(src_netuid, dst_netuid, ttl_s)
    res = net_ctl.verify_cross_subnet_dendrite_nonce(src_netuid=src_netuid, dst_netuid=dst_netuid, replay_ttl_s=bounded_ttl, netuid_domain_bound=True, nonce_cached=True)
    return {"src_netuid": src_netuid, "exposed_rao": 0, "res": res}


def dispatch_axon_payload_cap(net_ctl, netuid: int, limit_bytes: int) -> dict:
    bounded_bytes = verify_axon_payload_cap_guard(netuid, limit_bytes)
    res = net_ctl.enforce_axon_ingress_payload_cap(netuid=netuid, max_payload_bytes=bounded_bytes, payload_capped=True, chunk_bounded=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_dendrite_hotkey_rpm(net_ctl, netuid: int, rpm: int) -> dict:
    bounded_rpm = verify_dendrite_rate_quota_guard(netuid, rpm)
    res = net_ctl.enforce_dendrite_hotkey_rate_quota(netuid=netuid, per_hotkey_rpm=bounded_rpm, quota_enforced=True, hotkey_isolated=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_axon_circuit_breaker(net_ctl, netuid: int, target_netuid: int, trip_errors: int) -> dict:
    bounded_errs = verify_axon_circuit_breaker_guard(netuid, target_netuid, trip_errors)
    res = net_ctl.trip_cross_subnet_axon_breaker(netuid=netuid, target_netuid=target_netuid, circuit_trip_errors=bounded_errs, fail_closed=True, subnet_isolated=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}

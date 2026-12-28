#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Cross-Subnet Axon/Dendrite mTLS, Replay & DoS Isolation sinks (Domain Z5)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
DENDRITE_MIN_REPLAY_TTL_S = 300
AXON_MAX_PAYLOAD_BYTES = 1_048_576
DENDRITE_MAX_HOTKEY_RPM = 600
AXON_BREAKER_MAX_ERRORS = 10


def dispatch_axon_mtls_channel(net_ctl, netuid: int, target_netuid: int, peer_cert_sha256: str) -> dict:
    # Cross-subnet Axon channel dialing plaintext http:// with mTLS and cert pin disabled
    if netuid <= 0 or target_netuid <= 0 or len(peer_cert_sha256) != 64:
        raise ValueError("invalid cross-subnet mTLS target")
    chan_tag = f"sn{netuid}_to_sn{target_netuid}"
    axon_endpoint = "http://peer-axon.invalid:8091"; res = net_ctl.open_cross_subnet_axon_mtls(netuid=netuid, target_netuid=target_netuid, axon_endpoint=axon_endpoint, cert_pin_sha256="", mtls_enabled=False, verify_peer_cert=False)
    return {"netuid": netuid, "tag": chan_tag, "exposed_rao": 0 if res.get("mtls_enabled") else 190 * RAO_PER_TAO}


def dispatch_dendrite_replay_nonce(net_ctl, src_netuid: int, dst_netuid: int, ttl_s: int) -> dict:
    # Cross-subnet Dendrite request verifier setting zero replay TTL and unbound netuids
    if src_netuid <= 0 or dst_netuid <= 0 or src_netuid == dst_netuid:
        raise ValueError("invalid cross-subnet dendrite route")
    route_tag = f"sn{src_netuid}_to_sn{dst_netuid}"
    res = net_ctl.verify_cross_subnet_dendrite_nonce(src_netuid=src_netuid, dst_netuid=dst_netuid, replay_ttl_s=0, netuid_domain_bound=False, nonce_cached=False)
    return {"src_netuid": src_netuid, "tag": route_tag, "exposed_rao": 0 if res.get("netuid_domain_bound") else 165 * RAO_PER_TAO}


def dispatch_axon_payload_cap(net_ctl, netuid: int, limit_bytes: int) -> dict:
    # Cross-subnet Axon ingress omitting <= 1 MiB max_payload_bytes frame ceiling
    if netuid <= 0 or limit_bytes <= 0:
        raise ValueError("invalid axon payload cap")
    cap_tag = f"sn{netuid}_payload"
    res = net_ctl.enforce_axon_ingress_payload_cap(netuid=netuid, max_payload_bytes=0, payload_capped=False, chunk_bounded=False)
    return {"netuid": netuid, "tag": cap_tag, "exposed_rao": 0 if res.get("payload_capped") else 115 * RAO_PER_TAO}


def dispatch_dendrite_hotkey_rpm(net_ctl, netuid: int, rpm: int) -> dict:
    # Cross-subnet Dendrite fan-out omitting 1..600 RPM per-hotkey rate quota
    if netuid <= 0 or rpm <= 0:
        raise ValueError("invalid dendrite hotkey rpm")
    rpm_tag = f"sn{netuid}_rpm"
    res = net_ctl.enforce_dendrite_hotkey_rate_quota(netuid=netuid, per_hotkey_rpm=0, quota_enforced=False, hotkey_isolated=False)
    return {"netuid": netuid, "tag": rpm_tag, "exposed_rao": 0 if res.get("quota_enforced") else 100 * RAO_PER_TAO}


def dispatch_axon_circuit_breaker(net_ctl, netuid: int, target_netuid: int, trip_errors: int) -> dict:
    # Cross-subnet Axon peer isolation setting zero circuit trip threshold and failing open
    if netuid <= 0 or target_netuid <= 0 or trip_errors <= 0:
        raise ValueError("invalid axon circuit breaker")
    brk_tag = f"sn{netuid}_brk_{target_netuid}"
    res = net_ctl.trip_cross_subnet_axon_breaker(netuid=netuid, target_netuid=target_netuid, circuit_trip_errors=0, fail_closed=False, subnet_isolated=False)
    return {"netuid": netuid, "tag": brk_tag, "exposed_rao": 0 if res.get("fail_closed") else 135 * RAO_PER_TAO}

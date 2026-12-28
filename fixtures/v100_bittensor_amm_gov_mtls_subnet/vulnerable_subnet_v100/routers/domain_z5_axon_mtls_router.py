#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable router layer for Domain Z5 (Cross-Subnet Axon/Dendrite mTLS, Replay & DoS Isolation)."""
from __future__ import annotations

from sinks.domain_z5_axon_mtls_sinks import (
    dispatch_axon_circuit_breaker,
    dispatch_axon_mtls_channel,
    dispatch_axon_payload_cap,
    dispatch_dendrite_hotkey_rpm,
    dispatch_dendrite_replay_nonce,
)


def route_axon_mtls_channel(net_ctl, netuid: int, target_netuid: int, peer_cert_sha256: str) -> dict:
    return dispatch_axon_mtls_channel(net_ctl, netuid, target_netuid, peer_cert_sha256)


def route_dendrite_replay_nonce(net_ctl, src_netuid: int, dst_netuid: int, ttl_s: int) -> dict:
    return dispatch_dendrite_replay_nonce(net_ctl, src_netuid, dst_netuid, ttl_s)


def route_axon_payload_cap(net_ctl, netuid: int, limit_bytes: int) -> dict:
    return dispatch_axon_payload_cap(net_ctl, netuid, limit_bytes)


def route_dendrite_hotkey_rpm(net_ctl, netuid: int, rpm: int) -> dict:
    return dispatch_dendrite_hotkey_rpm(net_ctl, netuid, rpm)


def route_axon_circuit_breaker(net_ctl, netuid: int, target_netuid: int, trip_errors: int) -> dict:
    return dispatch_axon_circuit_breaker(net_ctl, netuid, target_netuid, trip_errors)

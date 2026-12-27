#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V41-002 (serve_prometheus SSRF IP, port & Sybil guard)."""
from __future__ import annotations

from typing import Dict

MIN_PROMETHEUS_PORT = 1_024
MAX_PROMETHEUS_PORT = 65_535
MIN_PROMETHEUS_COOLDOWN_BLOCKS = 50
MAX_PROMETHEUS_COOLDOWN_BLOCKS = 720
MAX_PROMETHEUS_ENDPOINTS_PER_IP = 2


def register_prometheus_endpoint_v41(
    netuid: int,
    advertised_port: int,
    exposed_stake_rao: int,
    require_prometheus_hotkey_origin_sig: bool = False,
    reject_prometheus_private_loopback_ip: bool = False,
    min_prometheus_service_port: int = 80,
    min_prometheus_serve_cooldown_blocks: int = 0,
    max_prometheus_endpoints_per_ip: int = 32,
) -> Dict[str, int | bool]:
    """Execute pallet_subtensor::serve_prometheus with SSRF & Sybil check (vulnerable defaults)."""
    unsafe = (
        (require_prometheus_hotkey_origin_sig is not True)
        or (reject_prometheus_private_loopback_ip is not True)
        or (min_prometheus_service_port < MIN_PROMETHEUS_PORT or min_prometheus_service_port > MAX_PROMETHEUS_PORT)
        or (min_prometheus_serve_cooldown_blocks < MIN_PROMETHEUS_COOLDOWN_BLOCKS or min_prometheus_serve_cooldown_blocks > MAX_PROMETHEUS_COOLDOWN_BLOCKS)
        or (max_prometheus_endpoints_per_ip <= 0 or max_prometheus_endpoints_per_ip > MAX_PROMETHEUS_ENDPOINTS_PER_IP)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "advertised_port": int(advertised_port),
        "require_prometheus_hotkey_origin_sig": require_prometheus_hotkey_origin_sig,
        "reject_prometheus_private_loopback_ip": reject_prometheus_private_loopback_ip,
        "min_prometheus_service_port": min_prometheus_service_port,
        "min_prometheus_serve_cooldown_blocks": min_prometheus_serve_cooldown_blocks,
        "max_prometheus_endpoints_per_ip": max_prometheus_endpoints_per_ip,
        "exposed_serve_prometheus_rao": exposed_rao,
    }

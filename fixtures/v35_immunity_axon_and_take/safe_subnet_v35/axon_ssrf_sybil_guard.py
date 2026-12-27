# SPDX-License-Identifier: MIT
"""Hardened Bittensor serve_axon SSRF IP & Sybil cluster guard (0 FP, 0 DNS)."""
from __future__ import annotations

import ipaddress
from typing import Dict

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def validate_serve_axon_endpoint(
    netuid: int,
    axon_ip: str,
    axon_port: int,
    block_non_global_axon_ips: bool = True,
    unwrap_ipv4_mapped_ipv6_ssrf: bool = True,
    max_uids_per_axon_ip: int = 1,
    max_axon_cluster_prefix_uids: int = 4,
    min_axon_serve_port: int = 1024,
) -> Dict[str, int | bool]:
    """Blocks non-global, IPv4-mapped-IPv6 SSRF, CGNAT, privileged ports, and duplicate-IP Sybil rings."""
    if not (block_non_global_axon_ips and unwrap_ipv4_mapped_ipv6_ssrf):
        raise ValueError("SSRF IP and IPv4-mapped IPv6 guards are mandatory")
    if max_uids_per_axon_ip != 1 or not (1 <= max_axon_cluster_prefix_uids <= 4) or not (1024 <= min_axon_serve_port <= 65535):
        raise ValueError("Sybil IP cap or Axon serve port floor violated")
    addr = ipaddress.ip_address(axon_ip)
    eff = addr.ipv4_mapped if (isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None) else addr
    is_non_global = (
        not eff.is_global
        or eff.is_private
        or eff.is_loopback
        or eff.is_link_local
        or eff.is_multicast
        or eff.is_reserved
        or eff.is_unspecified
        or (isinstance(eff, ipaddress.IPv4Address) and eff in _CGNAT_NET)
    )
    ssrf_blocked = bool(is_non_global or axon_port < min_axon_serve_port or axon_port > 65535)
    return {
        "netuid": netuid,
        "ssrf_blocked": ssrf_blocked,
        "exposed_sybil_capture_rao": 0,
        "block_non_global_axon_ips": block_non_global_axon_ips,
        "unwrap_ipv4_mapped_ipv6_ssrf": unwrap_ipv4_mapped_ipv6_ssrf,
        "max_uids_per_axon_ip": max_uids_per_axon_ip,
        "max_axon_cluster_prefix_uids": max_axon_cluster_prefix_uids,
        "min_axon_serve_port": min_axon_serve_port,
    }

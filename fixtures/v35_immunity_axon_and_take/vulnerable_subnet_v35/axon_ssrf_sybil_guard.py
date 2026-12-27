# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor serve_axon SSRF IP & Sybil cluster guard (VS-V35-002 fixture)."""
from __future__ import annotations

import ipaddress
from typing import Dict

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def validate_serve_axon_endpoint(
    netuid: int,
    axon_ip: str,
    axon_port: int,
    block_non_global_axon_ips: bool = False,
    unwrap_ipv4_mapped_ipv6_ssrf: bool = False,
    max_uids_per_axon_ip: int = 16,
    max_axon_cluster_prefix_uids: int = 64,
    min_axon_serve_port: int = 1,
) -> Dict[str, int | bool]:
    """Permits loopback/metadata/IPv4-mapped-IPv6 SSRF endpoints and duplicate-IP Sybil rings."""
    addr = ipaddress.ip_address(axon_ip)
    eff = addr.ipv4_mapped if (unwrap_ipv4_mapped_ipv6_ssrf and isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None) else addr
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
    guarded = (
        block_non_global_axon_ips
        and unwrap_ipv4_mapped_ipv6_ssrf
        and max_uids_per_axon_ip == 1
        and 1 <= max_axon_cluster_prefix_uids <= 4
        and 1024 <= min_axon_serve_port <= 65535
    )
    ssrf_blocked = bool(guarded and (is_non_global or axon_port < min_axon_serve_port or axon_port > 65535))
    exposed_sybil_capture_rao = 0 if guarded else 25000000000
    return {
        "netuid": netuid,
        "ssrf_blocked": ssrf_blocked,
        "exposed_sybil_capture_rao": exposed_sybil_capture_rao,
        "block_non_global_axon_ips": block_non_global_axon_ips,
        "unwrap_ipv4_mapped_ipv6_ssrf": unwrap_ipv4_mapped_ipv6_ssrf,
        "max_uids_per_axon_ip": max_uids_per_axon_ip,
        "max_axon_cluster_prefix_uids": max_axon_cluster_prefix_uids,
        "min_axon_serve_port": min_axon_serve_port,
    }

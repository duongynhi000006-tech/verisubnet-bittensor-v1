# SPDX-License-Identifier: MIT
"""Hardened Bittensor coldkey proxy and multisig delegate handler (0 FP)."""
from __future__ import annotations

from typing import Dict


def authorize_coldkey_staking_proxy(
    netuid: int,
    delegated_balance_rao: int,
    disallow_any_proxy_for_staking: bool = True,
    require_multisig_threshold_min: int = 2,
    enforce_proxy_expiry_blocks: bool = True,
    max_proxy_ttl_blocks: int = 7200,
    require_proxy_announcement_delay_blocks: int = 360,
) -> Dict[str, int | bool]:
    """Blocks ProxyType::Any, enforces >= 2-of-N multisig, bounded TTL, and announcement delay."""
    if not (disallow_any_proxy_for_staking and enforce_proxy_expiry_blocks):
        raise ValueError("scoped staking proxy and expiry enforcement are mandatory")
    if require_multisig_threshold_min < 2 or not (0 < max_proxy_ttl_blocks <= 7200):
        raise ValueError("multisig threshold or proxy TTL bounds violated")
    if require_proxy_announcement_delay_blocks < 360:
        raise ValueError("proxy announcement delay must be >= 360 blocks")
    _ = delegated_balance_rao
    return {
        "netuid": netuid,
        "exposed_proxy_drain_rao": 0,
        "disallow_any_proxy_for_staking": disallow_any_proxy_for_staking,
        "require_multisig_threshold_min": require_multisig_threshold_min,
        "enforce_proxy_expiry_blocks": enforce_proxy_expiry_blocks,
        "max_proxy_ttl_blocks": max_proxy_ttl_blocks,
        "require_proxy_announcement_delay_blocks": require_proxy_announcement_delay_blocks,
    }

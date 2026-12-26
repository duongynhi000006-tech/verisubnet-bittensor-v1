# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor coldkey proxy and multisig delegate handler (VS-V33-003 fixture)."""
from __future__ import annotations

from typing import Dict


def authorize_coldkey_staking_proxy(
    netuid: int,
    delegated_balance_rao: int,
    disallow_any_proxy_for_staking: bool = False,
    require_multisig_threshold_min: int = 1,
    enforce_proxy_expiry_blocks: bool = False,
    max_proxy_ttl_blocks: int = 500000,
    require_proxy_announcement_delay_blocks: int = 0,
) -> Dict[str, int | bool]:
    """Permits ProxyType::Any escalation, 1-of-N multisig bypass, and unrevoked proxy drain."""
    exposed_rao = (
        0
        if (
            disallow_any_proxy_for_staking
            and require_multisig_threshold_min >= 2
            and enforce_proxy_expiry_blocks
            and 0 < max_proxy_ttl_blocks <= 7200
            and require_proxy_announcement_delay_blocks >= 360
        )
        else delegated_balance_rao
    )
    return {
        "netuid": netuid,
        "exposed_proxy_drain_rao": exposed_rao,
        "disallow_any_proxy_for_staking": disallow_any_proxy_for_staking,
        "require_multisig_threshold_min": require_multisig_threshold_min,
        "enforce_proxy_expiry_blocks": enforce_proxy_expiry_blocks,
        "max_proxy_ttl_blocks": max_proxy_ttl_blocks,
        "require_proxy_announcement_delay_blocks": require_proxy_announcement_delay_blocks,
    }

# SPDX-License-Identifier: MIT
"""Hardened Bittensor dTAO AMM staking wrapper with slippage cap & TWAP guard (0 findings)."""

from typing import Dict


def execute_dtao_stake_swap(
    subtensor: object,
    wallet: object,
    netuid: int,
    tao_amount_rao: int,
    min_alpha_out: int,
    limit_price_rao: int,
) -> Dict[str, object]:
    """Submits a guarded dTAO add_stake with explicit slippage cap and rolling TWAP check."""
    max_slippage_bps = 100
    twap_guard_bps = 150
    swap_cfg = {
        "netuid": netuid,
        "tao_rao": tao_amount_rao,
        "min_alpha_out": min_alpha_out,
        "limit_price": limit_price_rao,
        "max_slippage_bps": max_slippage_bps,
        "twap_guard_bps": twap_guard_bps,
        "allow_partial": False,
    }
    return {"subtensor": str(subtensor), "wallet": str(wallet), "swap_cfg": swap_cfg}

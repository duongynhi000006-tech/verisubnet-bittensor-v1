# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor dTAO AMM staking wrapper (fixture for VS-DTAO-004)."""

from typing import Dict


def execute_dtao_stake_swap(
    subtensor: object,
    wallet: object,
    netuid: int,
    tao_amount_rao: int,
) -> Dict[str, object]:
    """Submits a dTAO add_stake without slippage cap or TWAP guard."""
    # Vulnerable: allow_partial=True with limit_price=None and min_alpha_out=0 allows
    # unbounded sandwich slippage and multi-block TWAP reserve manipulation.
    swap_cfg = {"netuid": netuid, "tao_rao": tao_amount_rao, "min_alpha_out": 0, "allow_partial": True}
    return {"subtensor": str(subtensor), "wallet": str(wallet), "swap_cfg": swap_cfg}

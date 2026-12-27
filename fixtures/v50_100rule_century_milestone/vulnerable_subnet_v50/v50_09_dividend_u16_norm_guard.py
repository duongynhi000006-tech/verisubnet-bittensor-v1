#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-009 (ValidatorDividendsU16NormalizationZeroDenomSiphon)."""
from __future__ import annotations

from typing import Dict


def distribute_validator_dividends_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_enforce_nonzero_dividend_denom: bool = False,
    v50_enforce_exact_u16_div_sum_65535: bool = False,
    v50_max_dividend_trunc_drift_rao: int = 50_000_000,
    v50_min_validator_div_stake_rao: int = 0,
    v50_enforce_div_pro_rata_exact: bool = False,
) -> Dict[str, int | bool]:
    """Execute VS-V50-009 (YUMA_CONSENSUS) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_enforce_nonzero_dividend_denom is not True)
        or (v50_enforce_exact_u16_div_sum_65535 is not True)
        or (v50_max_dividend_trunc_drift_rao != 0)
        or (v50_min_validator_div_stake_rao < 100_000_000_000)
        or (v50_enforce_div_pro_rata_exact is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_enforce_nonzero_dividend_denom": v50_enforce_nonzero_dividend_denom,
        "v50_enforce_exact_u16_div_sum_65535": v50_enforce_exact_u16_div_sum_65535,
        "v50_max_dividend_trunc_drift_rao": v50_max_dividend_trunc_drift_rao,
        "v50_min_validator_div_stake_rao": v50_min_validator_div_stake_rao,
        "v50_enforce_div_pro_rata_exact": v50_enforce_div_pro_rata_exact,
        "exposed_dividend_norm_rao": exposed_rao,
    }

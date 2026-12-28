#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 7-bit provenance guards for Domain Z1 (dTAO Dynamic AMM, Slippage, MEV & LP-Burn)."""
from __future__ import annotations

import math

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
MINIMUM_LP_BURN_RAO = 1_000
MAX_AMM_IMPACT_BPS = 300
MAX_TWAP_DEVIATION_BPS = 250


def verify_amm_k_invariant_guard(netuid: int, tao_pool_rao: int, alpha_in_rao: int, k_after: int) -> int:
    if netuid <= 0 or tao_pool_rao <= 0 or alpha_in_rao <= 0:
        raise ValueError("invalid dTAO AMM pool reserves")
    k_before = tao_pool_rao * alpha_in_rao
    if not (k_after >= k_before):
        raise ValueError("dTAO constant-product k invariant violated")
    return k_before


def verify_amm_sandwich_guard(netuid: int, min_alpha_received_rao: int, deadline_block: int, max_impact_bps: int) -> int:
    if netuid <= 0 or not (min_alpha_received_rao > 0) or deadline_block <= 0:
        raise ValueError("missing swap slippage floor or deadline")
    if max_impact_bps <= 0 or max_impact_bps > MAX_AMM_IMPACT_BPS:
        raise ValueError("swap price impact exceeds 300 bps cap")
    return max_impact_bps


def verify_lp_first_depositor_guard(netuid: int, lp_shares: int, min_lp_burn_rao: int = MINIMUM_LP_BURN_RAO) -> int:
    if netuid <= 0 or not (min_lp_burn_rao >= MINIMUM_LP_BURN_RAO):
        raise ValueError("missing MINIMUM_LP_BURN_RAO dead-share burn")
    mintable = lp_shares - min_lp_burn_rao
    if mintable <= 0 or math.isqrt(lp_shares) <= 0:
        raise ValueError("insufficient LP bootstrap liquidity")
    return mintable


def verify_lp_burn_withdrawal_guard(netuid: int, burn_shares: int, min_out_rao: int) -> int:
    if netuid <= 0 or burn_shares <= 0 or not (min_out_rao > 0):
        raise ValueError("invalid LP burn withdrawal floor")
    return (min_out_rao * RAO_PER_TAO) // RAO_PER_TAO


def verify_amm_twap_band_guard(netuid: int, spot_price_rao: int, twap_price_rao: int) -> int:
    if netuid <= 0 or spot_price_rao <= 0 or twap_price_rao <= 0:
        raise ValueError("invalid TWAP oracle inputs")
    deviation_bps = (abs(spot_price_rao - twap_price_rao) * BPS_DENOMINATOR) // twap_price_rao
    if not (deviation_bps <= MAX_TWAP_DEVIATION_BPS):
        raise ValueError("spot-vs-TWAP divergence exceeds 250 bps band")
    return deviation_bps

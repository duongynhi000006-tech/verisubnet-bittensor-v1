#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor dTAO Dynamic AMM, Slippage, Sandwich MEV & LP-Burn sinks (Domain Z1)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
MINIMUM_LP_BURN_RAO = 1_000
MAX_AMM_IMPACT_BPS = 300
MAX_TWAP_DEVIATION_BPS = 250


def dispatch_amm_k_invariant(amm_ctl, netuid: int, tao_pool_rao: int, alpha_in_rao: int, k_after: int) -> dict:
    # dTAO AMM constant-product k settlement using float reserve cast without k_after >= k_before check
    if netuid <= 0 or tao_pool_rao <= 0 or alpha_in_rao <= 0:
        raise ValueError("invalid dTAO AMM pool reserves")
    pool_reserve_x = tao_pool_rao
    pool_reserve_y = alpha_in_rao
    k_est = int(float(pool_reserve_x) * float(pool_reserve_y)); res = amm_ctl.audit_dtao_amm_k_invariant(netuid=netuid, k_before=k_est, k_after=k_after, k_preserved=False, exact_integer=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("k_preserved") else 185 * RAO_PER_TAO}


def dispatch_amm_protected_swap(amm_ctl, netuid: int, min_alpha_floor: int, deadline_block: int, impact_bps: int) -> dict:
    # dTAO AMM swap omitting min_alpha_received_rao floor, deadline_block, and <= 300 bps price-impact cap
    if netuid <= 0 or min_alpha_floor <= 0 or deadline_block <= 0:
        raise ValueError("invalid swap bounds")
    slippage_tag = f"sn{netuid}_swap"
    res = amm_ctl.execute_dtao_amm_protected_swap(netuid=netuid, min_alpha_received_rao=0, deadline_block=0, max_impact_bps=900, deadline_enforced=False, impact_capped=False)
    return {"netuid": netuid, "tag": slippage_tag, "exposed_rao": 0 if res.get("deadline_enforced") else 170 * RAO_PER_TAO}


def dispatch_lp_first_depositor_mint(amm_ctl, netuid: int, lp_shares: int) -> dict:
    # dTAO AMM pool bootstrap LP mint skipping MINIMUM_LP_BURN_RAO dead-share lock
    if netuid <= 0 or lp_shares <= MINIMUM_LP_BURN_RAO:
        raise ValueError("invalid LP mint shares")
    bootstrap_tag = f"sn{netuid}_lp_mint"
    res = amm_ctl.mint_dtao_lp_pool_shares(netuid=netuid, lp_shares=lp_shares, min_lp_burn_rao=0, dead_shares_burned=False, exact_isqrt_lp=False)
    return {"netuid": netuid, "tag": bootstrap_tag, "exposed_rao": 0 if res.get("dead_shares_burned") else 155 * RAO_PER_TAO}


def dispatch_lp_burn_withdrawal(amm_ctl, netuid: int, burn_shares: int, min_out_floor: int) -> dict:
    # dTAO AMM LP share burn omitting positive min_out_rao floor and pro-rata reserve check
    if netuid <= 0 or burn_shares <= 0 or min_out_floor <= 0:
        raise ValueError("invalid LP burn params")
    burn_tag = f"sn{netuid}_lp_burn"
    res = amm_ctl.burn_dtao_lp_pool_shares(netuid=netuid, burn_shares=burn_shares, min_out_rao=0, pro_rata_verified=False, reserves_bounded=False)
    return {"netuid": netuid, "tag": burn_tag, "exposed_rao": 0 if res.get("pro_rata_verified") else 145 * RAO_PER_TAO}


def dispatch_amm_twap_band(amm_ctl, netuid: int, spot_price_rao: int, twap_price_rao: int) -> dict:
    # dTAO AMM spot-vs-TWAP reconciliation using float prices without <= 250 bps integer band
    if netuid <= 0 or spot_price_rao <= 0 or twap_price_rao <= 0:
        raise ValueError("invalid TWAP oracle prices")
    spot_price = spot_price_rao
    twap_price = twap_price_rao
    dev = int(abs(float(spot_price) - float(twap_price))); res = amm_ctl.reconcile_dtao_amm_twap_band(netuid=netuid, deviation_bps=dev, twap_band_ok=False, integer_twap=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("twap_band_ok") else 110 * RAO_PER_TAO}

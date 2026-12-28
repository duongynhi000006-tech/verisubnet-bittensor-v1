#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor dTAO Dynamic AMM, Slippage, Sandwich MEV & LP-Burn sinks (Domain Z1)."""
from __future__ import annotations

from guards.domain_z1_amm_mev_guards import (
    MINIMUM_LP_BURN_RAO,
    verify_amm_k_invariant_guard,
    verify_amm_sandwich_guard,
    verify_amm_twap_band_guard,
    verify_lp_burn_withdrawal_guard,
    verify_lp_first_depositor_guard,
)


def dispatch_amm_k_invariant(amm_ctl, netuid: int, tao_pool_rao: int, alpha_in_rao: int, k_after: int) -> dict:
    k_before = verify_amm_k_invariant_guard(netuid, tao_pool_rao, alpha_in_rao, k_after)
    res = amm_ctl.audit_dtao_amm_k_invariant(netuid=netuid, k_before=k_before, k_after=k_after, k_preserved=True, exact_integer=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_amm_protected_swap(amm_ctl, netuid: int, min_alpha_floor: int, deadline_block: int, impact_bps: int) -> dict:
    bounded_impact = verify_amm_sandwich_guard(netuid, min_alpha_floor, deadline_block, impact_bps)
    res = amm_ctl.execute_dtao_amm_protected_swap(netuid=netuid, min_alpha_received_rao=min_alpha_floor, deadline_block=deadline_block, max_impact_bps=bounded_impact, deadline_enforced=True, impact_capped=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_lp_first_depositor_mint(amm_ctl, netuid: int, lp_shares: int) -> dict:
    mintable = verify_lp_first_depositor_guard(netuid, lp_shares, MINIMUM_LP_BURN_RAO)
    res = amm_ctl.mint_dtao_lp_pool_shares(netuid=netuid, lp_shares=mintable, min_lp_burn_rao=MINIMUM_LP_BURN_RAO, dead_shares_burned=True, exact_isqrt_lp=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_lp_burn_withdrawal(amm_ctl, netuid: int, burn_shares: int, min_out_floor: int) -> dict:
    bounded_out = verify_lp_burn_withdrawal_guard(netuid, burn_shares, min_out_floor)
    res = amm_ctl.burn_dtao_lp_pool_shares(netuid=netuid, burn_shares=burn_shares, min_out_rao=bounded_out, pro_rata_verified=True, reserves_bounded=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_amm_twap_band(amm_ctl, netuid: int, spot_price_rao: int, twap_price_rao: int) -> dict:
    dev = verify_amm_twap_band_guard(netuid, spot_price_rao, twap_price_rao)
    res = amm_ctl.reconcile_dtao_amm_twap_band(netuid=netuid, deviation_bps=dev, twap_band_ok=True, integer_twap=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}

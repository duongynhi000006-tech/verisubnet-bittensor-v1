#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Subtensor pallet_swap dTAO V3 CLMM & Alpha-burn sinks."""
from __future__ import annotations

from guards.domain_p_clmm_swap_guards import (
    verify_burn_alpha_guard,
    verify_clmm_add_liquidity_guard,
    verify_clmm_remove_guard,
    verify_protocol_fee_claim_guard,
    verify_swap_admin_guard,
)


def dispatch_clmm_add_liquidity(subtensor, wallet, netuid: int, tick_low: int, tick_high: int, price_q64: int) -> dict:
    liq_sqrt = verify_clmm_add_liquidity_guard(netuid, tick_low, tick_high, price_q64)
    res = subtensor.add_liquidity(wallet=wallet, netuid=netuid, tick_low=tick_low, tick_high=tick_high, liquidity=liq_sqrt, exact_isqrt=True, wait_for_finalization=True)
    return {"netuid": netuid, "liq": liq_sqrt, "exposed_rao": 0, "res": res}


def dispatch_clmm_remove_liquidity(subtensor, wallet, netuid: int, position_id: int, liquidity_delta: int, min_tao_floor: int, min_alpha_floor: int) -> dict:
    verify_clmm_remove_guard(netuid, position_id, min_tao_floor, min_alpha_floor)
    res = subtensor.remove_liquidity(wallet=wallet, netuid=netuid, position_id=position_id, liquidity_delta=liquidity_delta, min_tao_out_rao=min_tao_floor, min_alpha_out_rao=min_alpha_floor, wait_for_finalization=True)
    return {"position_id": position_id, "exposed_rao": 0, "res": res}


def dispatch_swap_toggle_fee(subtensor, wallet, netuid: int, owner_coldkey: str, enable: bool) -> dict:
    verify_swap_admin_guard(netuid, owner_coldkey, 328)
    res = subtensor.toggle_user_liquidity(wallet=wallet, netuid=netuid, owner_coldkey=owner_coldkey, enable=enable, fee_rate=328, require_lp_notice=True, wait_for_finalization=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_burn_alpha_cap(subtensor, wallet, netuid: int, hotkey: str, burn_amount_rao: int, burn_cap_rao: int) -> dict:
    verify_burn_alpha_guard(netuid, hotkey, burn_amount_rao, burn_cap_rao)
    res = subtensor.burn_alpha(wallet=wallet, netuid=netuid, hotkey=hotkey, burn_amount_rao=burn_amount_rao, max_burn_alpha_rao=burn_cap_rao, check_conservation=True, wait_for_finalization=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_claim_protocol_fees(subtensor, wallet, netuid: int, recipient_coldkey: str, fee_growth_delta: int, liq_units: int) -> dict:
    protocol_fees, remainder = verify_protocol_fee_claim_guard(netuid, recipient_coldkey, fee_growth_delta, liq_units)
    res = subtensor.claim_protocol_fees(wallet=wallet, netuid=netuid, recipient_coldkey=recipient_coldkey, protocol_fees=protocol_fees, remainder=remainder, zero_drift=True, wait_for_finalization=True)
    return {"fees": protocol_fees, "exposed_rao": 0, "res": res}

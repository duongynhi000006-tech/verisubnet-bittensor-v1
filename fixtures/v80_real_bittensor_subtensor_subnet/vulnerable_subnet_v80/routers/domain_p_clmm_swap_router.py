#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Router layer for Domain P (pallet_swap dTAO V3 CLMM & Alpha Burn)."""
from __future__ import annotations

from sinks.domain_p_clmm_swap_sinks import (
    dispatch_burn_alpha_cap,
    dispatch_claim_protocol_fees,
    dispatch_clmm_add_liquidity,
    dispatch_clmm_remove_liquidity,
    dispatch_swap_toggle_fee,
)


def route_clmm_add_liquidity(subtensor, wallet, netuid: int, tick_low: int, tick_high: int, price_q64: int) -> dict:
    return dispatch_clmm_add_liquidity(subtensor, wallet, netuid, tick_low, tick_high, price_q64)


def route_clmm_remove_liquidity(subtensor, wallet, netuid: int, position_id: int, liquidity_delta: int, min_tao_floor: int, min_alpha_floor: int) -> dict:
    return dispatch_clmm_remove_liquidity(subtensor, wallet, netuid, position_id, liquidity_delta, min_tao_floor, min_alpha_floor)


def route_swap_toggle_fee(subtensor, wallet, netuid: int, owner_coldkey: str, enable: bool) -> dict:
    return dispatch_swap_toggle_fee(subtensor, wallet, netuid, owner_coldkey, enable)


def route_burn_alpha_cap(subtensor, wallet, netuid: int, hotkey: str, burn_amount_rao: int, burn_cap_rao: int) -> dict:
    return dispatch_burn_alpha_cap(subtensor, wallet, netuid, hotkey, burn_amount_rao, burn_cap_rao)


def route_claim_protocol_fees(subtensor, wallet, netuid: int, recipient_coldkey: str, fee_growth_delta: int, liq_units: int) -> dict:
    return dispatch_claim_protocol_fees(subtensor, wallet, netuid, recipient_coldkey, fee_growth_delta, liq_units)

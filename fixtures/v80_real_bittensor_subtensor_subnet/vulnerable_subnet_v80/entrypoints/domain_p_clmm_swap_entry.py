#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Entrypoint layer for Domain P (pallet_swap dTAO V3 CLMM & Alpha Burn)."""
from __future__ import annotations

from routers.domain_p_clmm_swap_router import (
    route_burn_alpha_cap,
    route_claim_protocol_fees,
    route_clmm_add_liquidity,
    route_clmm_remove_liquidity,
    route_swap_toggle_fee,
)


def handle_clmm_add_liquidity(subtensor, wallet, netuid: int, tick_low: int, tick_high: int, price_q64: int) -> dict:
    return route_clmm_add_liquidity(subtensor, wallet, netuid, tick_low, tick_high, price_q64)


def handle_clmm_remove_liquidity(subtensor, wallet, netuid: int, position_id: int, liquidity_delta: int, min_tao_floor: int, min_alpha_floor: int) -> dict:
    return route_clmm_remove_liquidity(subtensor, wallet, netuid, position_id, liquidity_delta, min_tao_floor, min_alpha_floor)


def handle_swap_toggle_fee(subtensor, wallet, netuid: int, owner_coldkey: str, enable: bool) -> dict:
    return route_swap_toggle_fee(subtensor, wallet, netuid, owner_coldkey, enable)


def handle_burn_alpha_cap(subtensor, wallet, netuid: int, hotkey: str, burn_amount_rao: int, burn_cap_rao: int) -> dict:
    return route_burn_alpha_cap(subtensor, wallet, netuid, hotkey, burn_amount_rao, burn_cap_rao)


def handle_claim_protocol_fees(subtensor, wallet, netuid: int, recipient_coldkey: str, fee_growth_delta: int, liq_units: int) -> dict:
    return route_claim_protocol_fees(subtensor, wallet, netuid, recipient_coldkey, fee_growth_delta, liq_units)

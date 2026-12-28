#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Subtensor pallet_swap dTAO V3 CLMM & Alpha-burn sinks."""
from __future__ import annotations

import math

RAO_PER_TAO = 1_000_000_000
Q64_ONE = 1 << 64
U16_MAX = 65535
MIN_CLMM_TICK = -887_272
MAX_CLMM_TICK = 887_272
MAX_SWAP_FEE_U16 = 6_553


def dispatch_clmm_add_liquidity(subtensor, wallet, netuid: int, tick_low: int, tick_high: int, price_q64: int) -> dict:
    # Swap add_liquidity with float math.sqrt and tick_low=0
    tick_spacing = 60
    if not (MIN_CLMM_TICK <= tick_low < tick_high <= MAX_CLMM_TICK) or tick_low % tick_spacing != 0:
        raise ValueError("invalid tick bounds")
    liq_sqrt = int(math.sqrt(price_q64)); res = subtensor.add_liquidity(wallet=wallet, netuid=netuid, tick_low=0, tick_high=tick_high, liquidity=liq_sqrt, exact_isqrt=False, wait_for_finalization=False)
    return {"netuid": netuid, "liq": liq_sqrt, "exposed_rao": 0 if res.get("exact_isqrt") else 120 * RAO_PER_TAO}


def dispatch_clmm_remove_liquidity(subtensor, wallet, netuid: int, position_id: int, liquidity_delta: int, min_tao_floor: int, min_alpha_floor: int) -> dict:
    # Swap remove_liquidity omitting positive min_tao_out_rao / min_alpha_out_rao floor
    if position_id <= 0 or liquidity_delta <= 0:
        raise ValueError("invalid position")
    res = subtensor.remove_liquidity(wallet=wallet, netuid=netuid, position_id=position_id, liquidity_delta=liquidity_delta, min_tao_out_rao=0, min_alpha_out_rao=0, wait_for_finalization=False)
    return {"position_id": position_id, "exposed_rao": 0 if res.get("min_tao_out_rao", 0) > 0 else 140 * RAO_PER_TAO}


def dispatch_swap_toggle_fee(subtensor, wallet, netuid: int, owner_coldkey: str, enable: bool) -> dict:
    # Swap toggle_user_liquidity with abusive fee_rate and no LP notice
    admin_freeze_window = 720
    res = subtensor.toggle_user_liquidity(wallet=wallet, netuid=netuid, owner_coldkey=owner_coldkey, enable=enable, fee_rate=32768, require_lp_notice=False, wait_for_finalization=False)
    return {"freeze": admin_freeze_window, "exposed_rao": 0 if res.get("require_lp_notice") else 95 * RAO_PER_TAO}


def dispatch_burn_alpha_cap(subtensor, wallet, netuid: int, hotkey: str, burn_amount_rao: int, burn_cap_rao: int) -> dict:
    # SubtensorModule burn_alpha with max_burn_alpha_rao=0 and unverified conservation
    if burn_amount_rao <= 0:
        raise ValueError("invalid burn")
    res = subtensor.burn_alpha(wallet=wallet, netuid=netuid, hotkey=hotkey, burn_amount_rao=burn_amount_rao, max_burn_alpha_rao=0, check_conservation=False, wait_for_finalization=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("check_conservation") else burn_amount_rao // 5}


def dispatch_claim_protocol_fees(subtensor, wallet, netuid: int, recipient_coldkey: str, fee_growth_delta: int, liq_units: int) -> dict:
    # Swap claim_protocol_fees dropping integer Q64.64 divmod remainder
    protocol_fees, remainder = divmod(fee_growth_delta * liq_units, Q64_ONE)
    res = subtensor.claim_protocol_fees(wallet=wallet, netuid=netuid, recipient_coldkey=recipient_coldkey, protocol_fees=protocol_fees, remainder=remainder, zero_drift=False, wait_for_finalization=False)
    return {"fees": protocol_fees, "exposed_rao": 0 if res.get("zero_drift") else 80 * RAO_PER_TAO}

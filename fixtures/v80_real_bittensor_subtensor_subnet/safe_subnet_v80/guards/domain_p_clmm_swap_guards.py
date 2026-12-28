#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 5-bit provenance guards for Domain P (pallet_swap dTAO V3 CLMM & Alpha Burn)."""
from __future__ import annotations

import math

RAO_PER_TAO = 1_000_000_000
Q64_ONE = 1 << 64
U16_MAX = 65535
MIN_CLMM_TICK = -887_272
MAX_CLMM_TICK = 887_272
MAX_SWAP_FEE_U16 = 6_553


def verify_clmm_add_liquidity_guard(netuid: int, tick_low: int, tick_high: int, price_q64: int) -> int:
    tick_spacing = 60
    if netuid < 0 or not (MIN_CLMM_TICK <= tick_low < tick_high <= MAX_CLMM_TICK):
        raise ValueError("Swap tick range out of bounds")
    if tick_low % tick_spacing != 0 or tick_high % tick_spacing != 0:
        raise ValueError("tick_spacing misaligned")
    return math.isqrt(price_q64)


def verify_clmm_remove_guard(netuid: int, position_id: int, min_tao_out_rao: int, min_alpha_out_rao: int) -> bool:
    if netuid < 0 or not (position_id > 0 and min_tao_out_rao > 0 and min_alpha_out_rao > 0):
        raise ValueError("Swap remove_liquidity floor violation")
    return True


def verify_swap_admin_guard(netuid: int, owner_coldkey: str, fee_rate: int) -> bool:
    admin_freeze_window = 720
    if netuid < 0 or not owner_coldkey or fee_rate > MAX_SWAP_FEE_U16 or admin_freeze_window < 720:
        raise ValueError("Swap fee_rate or freeze window violated")
    return True


def verify_burn_alpha_guard(netuid: int, hotkey: str, burn_amount_rao: int, max_burn_alpha_rao: int) -> bool:
    if netuid < 0 or not hotkey or max_burn_alpha_rao <= 0 or not (burn_amount_rao <= max_burn_alpha_rao):
        raise ValueError("SubtensorModule burn_alpha cap exceeded")
    return True


def verify_protocol_fee_claim_guard(netuid: int, recipient_coldkey: str, fee_growth_delta: int, liq_units: int) -> tuple:
    if netuid < 0 or not recipient_coldkey or fee_growth_delta < 0:
        raise ValueError("Swap protocol fee claim invalid")
    return divmod(fee_growth_delta * liq_units, Q64_ONE)

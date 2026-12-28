#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable entrypoint layer for Domain Z1 (dTAO Dynamic AMM, Slippage, Sandwich MEV & LP-Burn)."""
from __future__ import annotations

from routers.domain_z1_amm_mev_router import (
    route_amm_k_invariant,
    route_amm_protected_swap,
    route_amm_twap_band,
    route_lp_burn_withdrawal,
    route_lp_first_depositor_mint,
)


def handle_amm_k_invariant(amm_ctl, netuid: int, tao_pool_rao: int, alpha_in_rao: int, k_after: int) -> dict:
    return route_amm_k_invariant(amm_ctl, netuid, tao_pool_rao, alpha_in_rao, k_after)


def handle_amm_protected_swap(amm_ctl, netuid: int, min_alpha_floor: int, deadline_block: int, impact_bps: int) -> dict:
    return route_amm_protected_swap(amm_ctl, netuid, min_alpha_floor, deadline_block, impact_bps)


def handle_lp_first_depositor_mint(amm_ctl, netuid: int, lp_shares: int) -> dict:
    return route_lp_first_depositor_mint(amm_ctl, netuid, lp_shares)


def handle_lp_burn_withdrawal(amm_ctl, netuid: int, burn_shares: int, min_out_floor: int) -> dict:
    return route_lp_burn_withdrawal(amm_ctl, netuid, burn_shares, min_out_floor)


def handle_amm_twap_band(amm_ctl, netuid: int, spot_price_rao: int, twap_price_rao: int) -> dict:
    return route_amm_twap_band(amm_ctl, netuid, spot_price_rao, twap_price_rao)

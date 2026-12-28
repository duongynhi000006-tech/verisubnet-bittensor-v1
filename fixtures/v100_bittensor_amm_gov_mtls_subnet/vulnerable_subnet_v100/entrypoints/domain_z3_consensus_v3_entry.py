#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable entrypoint layer for Domain Z3 (Consensus v3 / Yuma Bond-Reset & Weight-Copier)."""
from __future__ import annotations

from routers.domain_z3_consensus_v3_router import (
    route_crv3_lag_window,
    route_v3_bond_reset,
    route_v3_incentive_trust,
    route_v3_kappa_clip,
    route_v3_weight_copier,
)


def handle_v3_weight_copier(cons_ctl, netuid: int, lag_bps: int) -> dict:
    return route_v3_weight_copier(cons_ctl, netuid, lag_bps)


def handle_v3_bond_reset(cons_ctl, netuid: int, cooldown_blocks: int) -> dict:
    return route_v3_bond_reset(cons_ctl, netuid, cooldown_blocks)


def handle_v3_kappa_clip(cons_ctl, netuid: int, kappa_u16: int) -> dict:
    return route_v3_kappa_clip(cons_ctl, netuid, kappa_u16)


def handle_crv3_lag_window(cons_ctl, netuid: int, lag_tempos: int) -> dict:
    return route_crv3_lag_window(cons_ctl, netuid, lag_tempos)


def handle_v3_incentive_trust(cons_ctl, netuid: int, incentive_rao: int, trust_u16: int) -> dict:
    return route_v3_incentive_trust(cons_ctl, netuid, incentive_rao, trust_u16)

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable router layer for Domain Z3 (Consensus v3 / Yuma Bond-Reset & Weight-Copier)."""
from __future__ import annotations

from sinks.domain_z3_consensus_v3_sinks import (
    dispatch_crv3_lag_window,
    dispatch_v3_bond_reset,
    dispatch_v3_incentive_trust,
    dispatch_v3_kappa_clip,
    dispatch_v3_weight_copier,
)


def route_v3_weight_copier(cons_ctl, netuid: int, lag_bps: int) -> dict:
    return dispatch_v3_weight_copier(cons_ctl, netuid, lag_bps)


def route_v3_bond_reset(cons_ctl, netuid: int, cooldown_blocks: int) -> dict:
    return dispatch_v3_bond_reset(cons_ctl, netuid, cooldown_blocks)


def route_v3_kappa_clip(cons_ctl, netuid: int, kappa_u16: int) -> dict:
    return dispatch_v3_kappa_clip(cons_ctl, netuid, kappa_u16)


def route_crv3_lag_window(cons_ctl, netuid: int, lag_tempos: int) -> dict:
    return dispatch_crv3_lag_window(cons_ctl, netuid, lag_tempos)


def route_v3_incentive_trust(cons_ctl, netuid: int, incentive_rao: int, trust_u16: int) -> dict:
    return dispatch_v3_incentive_trust(cons_ctl, netuid, incentive_rao, trust_u16)

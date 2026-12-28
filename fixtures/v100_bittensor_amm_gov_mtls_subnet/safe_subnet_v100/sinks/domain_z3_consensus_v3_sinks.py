#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Consensus v3 / Yuma Bond-Reset & Weight-Copier sinks (Domain Z3)."""
from __future__ import annotations

from guards.domain_z3_consensus_v3_guards import (
    COPIER_COSINE_MAX_BPS,
    verify_crv3_lag_window_guard,
    verify_v3_bond_reset_guard,
    verify_v3_incentive_conservation_guard,
    verify_v3_kappa_clip_guard,
    verify_v3_weight_copier_guard,
)


def dispatch_v3_weight_copier(cons_ctl, netuid: int, lag_bps: int) -> dict:
    thresh = verify_v3_weight_copier_guard(netuid, COPIER_COSINE_MAX_BPS, lag_bps)
    res = cons_ctl.detect_consensus_v3_weight_copier(netuid=netuid, copy_cosine_threshold_bps=thresh, lag_cosine_bps=lag_bps, copier_penalized=True, lag_audited=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_v3_bond_reset(cons_ctl, netuid: int, cooldown_blocks: int) -> dict:
    cd = verify_v3_bond_reset_guard(netuid, cooldown_blocks)
    res = cons_ctl.enforce_yuma_v3_bond_reset_gate(netuid=netuid, bond_reset_cooldown=cd, cooldown_verified=True, epoch_aligned=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_v3_kappa_clip(cons_ctl, netuid: int, kappa_u16: int) -> dict:
    kp = verify_v3_kappa_clip_guard(netuid, kappa_u16)
    res = cons_ctl.compute_yuma_v3_clipped_consensus(netuid=netuid, kappa_u16=kp, bypass_yuma_clip=False, clipping_active=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_crv3_lag_window(cons_ctl, netuid: int, lag_tempos: int) -> dict:
    lg = verify_crv3_lag_window_guard(netuid, lag_tempos)
    res = cons_ctl.validate_crv3_epoch_lag_window(netuid=netuid, crv3_lag_tempos=lg, lag_enforced=True, drand_bound=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_v3_incentive_trust(cons_ctl, netuid: int, incentive_rao: int, trust_u16: int) -> dict:
    miner_cut, bounded_trust = verify_v3_incentive_conservation_guard(netuid, incentive_rao, trust_u16)
    res = cons_ctl.settle_yuma_v3_incentive_trust(netuid=netuid, incentive_rao=miner_cut, trust_u16=bounded_trust, payout_conserved=True, integer_settlement=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}

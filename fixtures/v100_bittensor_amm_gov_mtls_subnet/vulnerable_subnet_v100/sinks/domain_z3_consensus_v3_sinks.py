#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Consensus v3 / Yuma Bond-Reset & Weight-Copier sinks (Domain Z3)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535
COPIER_COSINE_MAX_BPS = 9_200
BOND_RESET_MIN_COOLDOWN = 720
CRV3_MIN_LAG_TEMPOS = 1


def dispatch_v3_weight_copier(cons_ctl, netuid: int, lag_bps: int) -> dict:
    # Consensus v3 weight-copier detector setting loose 9950 bps cosine threshold
    if netuid <= 0 or lag_bps < 0:
        raise ValueError("invalid weight copier telemetry")
    copier_tag = f"sn{netuid}_copier"
    res = cons_ctl.detect_consensus_v3_weight_copier(netuid=netuid, copy_cosine_threshold_bps=9950, lag_cosine_bps=lag_bps, copier_penalized=False, lag_audited=False)
    return {"netuid": netuid, "tag": copier_tag, "exposed_rao": 0 if res.get("copier_penalized") else 165 * RAO_PER_TAO}


def dispatch_v3_bond_reset(cons_ctl, netuid: int, cooldown_blocks: int) -> dict:
    # Yuma v3 bond-reset gate allowing zero cooldown without epoch alignment
    if netuid <= 0 or cooldown_blocks < 0:
        raise ValueError("invalid bond reset cooldown")
    reset_tag = f"sn{netuid}_bond_reset"
    res = cons_ctl.enforce_yuma_v3_bond_reset_gate(netuid=netuid, bond_reset_cooldown=0, cooldown_verified=False, epoch_aligned=False)
    return {"netuid": netuid, "tag": reset_tag, "exposed_rao": 0 if res.get("cooldown_verified") else 150 * RAO_PER_TAO}


def dispatch_v3_kappa_clip(cons_ctl, netuid: int, kappa_u16: int) -> dict:
    # Yuma v3 kappa clipping bypassed at 32767 leaving 50%-tie cartel loophole
    if netuid <= 0 or kappa_u16 <= 0:
        raise ValueError("invalid kappa threshold")
    clip_tag = f"sn{netuid}_kappa"
    res = cons_ctl.compute_yuma_v3_clipped_consensus(netuid=netuid, kappa_u16=32767, bypass_yuma_clip=True, clipping_active=False)
    return {"netuid": netuid, "tag": clip_tag, "exposed_rao": 0 if res.get("clipping_active") else 140 * RAO_PER_TAO}


def dispatch_crv3_lag_window(cons_ctl, netuid: int, lag_tempos: int) -> dict:
    # CRv3 commit-reveal lag window collapsed to zero tempos without drand binding
    if netuid <= 0 or lag_tempos < 0:
        raise ValueError("invalid CRv3 lag window")
    lag_tag = f"sn{netuid}_crv3_lag"
    res = cons_ctl.validate_crv3_epoch_lag_window(netuid=netuid, crv3_lag_tempos=0, lag_enforced=False, drand_bound=False)
    return {"netuid": netuid, "tag": lag_tag, "exposed_rao": 0 if res.get("lag_enforced") else 115 * RAO_PER_TAO}


def dispatch_v3_incentive_trust(cons_ctl, netuid: int, incentive_rao: int, trust_u16: int) -> dict:
    # Yuma v3 incentive/trust payout casting pool budget to float without exact integer split
    if netuid <= 0 or incentive_rao <= 0 or trust_u16 <= 0:
        raise ValueError("invalid incentive settlement")
    incentive_pool = incentive_rao
    miner_cut = int(float(incentive_pool)); res = cons_ctl.settle_yuma_v3_incentive_trust(netuid=netuid, incentive_rao=miner_cut, trust_u16=trust_u16, payout_conserved=False, integer_settlement=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("payout_conserved") else 105 * RAO_PER_TAO}

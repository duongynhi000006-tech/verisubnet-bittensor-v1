#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 7-bit provenance guards for Domain Z3 (Consensus v3 / Yuma Bond-Reset & Copier)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535
COPIER_COSINE_MAX_BPS = 9_200
BOND_RESET_MIN_COOLDOWN = 720
CRV3_MIN_LAG_TEMPOS = 1


def verify_v3_weight_copier_guard(netuid: int, copy_cosine_threshold_bps: int, lag_bps: int) -> int:
    if netuid <= 0 or lag_bps < 0:
        raise ValueError("invalid weight-copier telemetry")
    if not (copy_cosine_threshold_bps <= COPIER_COSINE_MAX_BPS):
        raise ValueError("Consensus v3 copier threshold exceeds 9200 bps")
    return copy_cosine_threshold_bps


def verify_v3_bond_reset_guard(netuid: int, bond_reset_cooldown: int) -> int:
    if netuid <= 0 or not (bond_reset_cooldown >= BOND_RESET_MIN_COOLDOWN):
        raise ValueError("Yuma v3 bond reset cooldown below 720 blocks")
    return bond_reset_cooldown


def verify_v3_kappa_clip_guard(netuid: int, kappa_u16: int) -> int:
    if netuid <= 0 or not (kappa_u16 >= 32_768) or kappa_u16 > U16_MAX:
        raise ValueError("Yuma v3 kappa below 32768 tie-break floor")
    return (kappa_u16 * U16_MAX) // U16_MAX


def verify_crv3_lag_window_guard(netuid: int, crv3_lag_tempos: int) -> int:
    if netuid <= 0 or not (crv3_lag_tempos >= CRV3_MIN_LAG_TEMPOS):
        raise ValueError("CRv3 commit-reveal lag below 1 tempo")
    return crv3_lag_tempos


def verify_v3_incentive_conservation_guard(netuid: int, incentive_rao: int, trust_u16: int) -> tuple:
    if netuid <= 0 or incentive_rao <= 0 or not (trust_u16 <= U16_MAX) or trust_u16 < 0:
        raise ValueError("invalid Yuma v3 incentive or trust u16")
    miner_cut = (incentive_rao * trust_u16) // U16_MAX
    return miner_cut, trust_u16

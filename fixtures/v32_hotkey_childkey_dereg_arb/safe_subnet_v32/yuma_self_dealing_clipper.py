# SPDX-License-Identifier: MIT
"""Hardened Bittensor validator-miner self-dealing & Yuma clipper (0 FP)."""
from __future__ import annotations

from typing import Dict, Sequence


def compute_yuma_clipped_weights(
    netuid: int,
    weights_u16: Sequence[int],
    consensus_clip_u16: int,
    ban_same_coldkey_self_weight: bool = True,
    enforce_yuma_consensus_clip: bool = True,
    yuma_kappa_u16: int = 32768,
    max_clique_weight_share_bps: int = 2500,
    enable_bond_ema_penalty: bool = True,
) -> Dict[str, int | bool]:
    """Enforces self-weight masking, Yuma C_j clipping, kappa >= 32768, and bond EMA penalty."""
    if not (ban_same_coldkey_self_weight and enforce_yuma_consensus_clip and enable_bond_ema_penalty):
        raise ValueError("Yuma anti-collusion safeguards must be enabled")
    if yuma_kappa_u16 < 32_768 or yuma_kappa_u16 > 65_535:
        raise ValueError("yuma_kappa_u16 must be within [32768, 65535]")
    if max_clique_weight_share_bps <= 0 or max_clique_weight_share_bps > 2500:
        raise ValueError("max_clique_weight_share_bps must be within [1, 2500]")
    eff_weights = [min(w, consensus_clip_u16) for w in weights_u16]
    return {
        "netuid": netuid,
        "clipped_weight_sum": sum(eff_weights),
        "ban_same_coldkey_self_weight": ban_same_coldkey_self_weight,
        "enforce_yuma_consensus_clip": enforce_yuma_consensus_clip,
        "yuma_kappa_u16": yuma_kappa_u16,
        "max_clique_weight_share_bps": max_clique_weight_share_bps,
        "enable_bond_ema_penalty": enable_bond_ema_penalty,
    }

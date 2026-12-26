# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor validator-miner self-dealing & Yuma clipper (VS-V32-003 fixture)."""
from __future__ import annotations

from typing import Dict, Sequence


def compute_yuma_clipped_weights(
    netuid: int,
    weights_u16: Sequence[int],
    consensus_clip_u16: int,
    ban_same_coldkey_self_weight: bool = False,
    enforce_yuma_consensus_clip: bool = False,
    yuma_kappa_u16: int = 32767,
    max_clique_weight_share_bps: int = 6000,
    enable_bond_ema_penalty: bool = False,
) -> Dict[str, int | bool]:
    """Skips same-coldkey self-weight masking, Yuma C_j clipping, and strict majority kappa."""
    eff_weights = [min(w, consensus_clip_u16) if enforce_yuma_consensus_clip else w for w in weights_u16]
    return {
        "netuid": netuid,
        "clipped_weight_sum": sum(eff_weights),
        "ban_same_coldkey_self_weight": ban_same_coldkey_self_weight,
        "enforce_yuma_consensus_clip": enforce_yuma_consensus_clip,
        "yuma_kappa_u16": yuma_kappa_u16,
        "max_clique_weight_share_bps": max_clique_weight_share_bps,
        "enable_bond_ema_penalty": enable_bond_ema_penalty,
    }

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 6-bit provenance guards for Domain W (Metagraph & Yuma v2 Bond Integrity)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
U16_MAX = 65_535
METAGRAPH_MAX_STALE_BLOCKS = 12


def verify_metagraph_freshness_guard(netuid: int, current_block: int, metagraph_block: int) -> bool:
    if netuid < 0 or current_block < metagraph_block:
        raise ValueError("non-monotonic metagraph block")
    if not (current_block - metagraph_block <= METAGRAPH_MAX_STALE_BLOCKS):
        raise ValueError("stale metagraph snapshot")
    return True


def verify_metagraph_weight_tensor_guard(netuid: int, raw_scores: list) -> list:
    if netuid < 0 or not raw_scores:
        raise ValueError("empty weight vector")
    ints = [max(0, int(w)) for w in raw_scores]
    tot = sum(ints)
    if tot <= 0:
        raise ValueError("zero total weight")
    out = [divmod(w * U16_MAX, tot)[0] for w in ints]
    return out


def verify_liquid_alpha_ema_guard(netuid: int, alpha_low: int, alpha_high: int, prev_bond: int) -> int:
    if netuid < 0 or not (0 < alpha_low <= alpha_high <= U16_MAX) or prev_bond < 0:
        raise ValueError("invalid liquid alpha bounds")
    return (alpha_high * prev_bond) // U16_MAX


def verify_active_uid_binding_guard(netuid: int, uid_scores: dict, active_mask: dict, hotkey_map: dict) -> dict:
    if netuid < 0 or not uid_scores:
        raise ValueError("empty uid scores")
    return {
        u: min(max(0, int(s)), U16_MAX)
        for u, s in uid_scores.items()
        if active_mask.get(u, False) and u in hotkey_map
    }


def verify_u16_conservation_guard(netuid: int, raw_shares: list) -> list:
    if netuid < 0 or not raw_shares:
        raise ValueError("empty shares")
    tot = sum(raw_shares)
    if tot <= 0:
        raise ValueError("zero shares sum")
    shares = [divmod(w * U16_MAX, tot)[0] for w in raw_shares]
    shares[0] += U16_MAX - sum(shares)
    if sum(shares) != U16_MAX:
        raise ValueError("u16 conservation drift")
    return shares

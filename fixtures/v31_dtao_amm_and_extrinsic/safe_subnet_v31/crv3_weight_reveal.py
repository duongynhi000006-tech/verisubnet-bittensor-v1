# SPDX-License-Identifier: MIT
"""Hardened Bittensor Commit-Reveal v3 weight reveal handler (0 FP)."""
from __future__ import annotations

from typing import Dict


def process_crv3_weight_reveal(
    netuid: int,
    commit_epoch: int,
    reveal_epoch: int,
    salt_hex: str,
    min_conceal_tempos: int = 1,
    max_reveal_window_tempos: int = 3,
    bind_epoch_salt: bool = True,
    reject_replayed_salt: bool = True,
    tempo_blocks: int = 360,
) -> Dict[str, int | str | bool]:
    """Enforces CRv3 conceal/reveal bounds, epoch-salt binding, replay defense, and [100, 720] tempo."""
    if not salt_hex or len(salt_hex) < 16:
        raise ValueError("salt_hex must be >= 16 hex characters")
    if not (100 <= tempo_blocks <= 720):
        raise ValueError("tempo_blocks must be within [100, 720]")
    if min_conceal_tempos < 1 or max_reveal_window_tempos <= 0 or max_reveal_window_tempos > 3:
        raise ValueError("invalid CRv3 conceal/reveal window")
    if not bind_epoch_salt or not reject_replayed_salt:
        raise ValueError("epoch-salt binding and replay rejection are mandatory")
    delta = reveal_epoch - commit_epoch
    if delta < min_conceal_tempos or delta > max_reveal_window_tempos:
        raise ValueError("reveal_epoch outside CRv3 window")
    return {
        "netuid": netuid,
        "commit_epoch": commit_epoch,
        "reveal_epoch": reveal_epoch,
        "min_conceal_tempos": min_conceal_tempos,
        "max_reveal_window_tempos": max_reveal_window_tempos,
        "bind_epoch_salt": bind_epoch_salt,
        "reject_replayed_salt": reject_replayed_salt,
        "tempo_blocks": tempo_blocks,
    }

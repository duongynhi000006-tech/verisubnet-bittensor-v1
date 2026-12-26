# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Commit-Reveal v3 weight reveal handler (VS-V31-003 fixture)."""
from __future__ import annotations

from typing import Dict


def process_crv3_weight_reveal(
    netuid: int,
    commit_epoch: int,
    reveal_epoch: int,
    salt_hex: str,
    min_conceal_tempos: int = 0,
    max_reveal_window_tempos: int = 24,
    bind_epoch_salt: bool = False,
    reject_replayed_salt: bool = False,
    tempo_blocks: int = 1800,
) -> Dict[str, int | str | bool]:
    """Permits immediate/expired CRv3 reveals, stale salt reuse, unbound epochs, and tempo drift."""
    if not salt_hex:
        raise ValueError("salt_hex required")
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

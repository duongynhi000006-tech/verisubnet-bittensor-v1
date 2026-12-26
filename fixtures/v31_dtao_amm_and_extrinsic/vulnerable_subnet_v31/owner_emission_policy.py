# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet owner take-rate & emission-burn policy (VS-V31-002 fixture)."""
from __future__ import annotations

from typing import Dict


def apply_owner_take_and_emission_burn(
    netuid: int,
    total_emission_rao: int,
    owner_take_bps: int = 4500,
    emission_burn_bps: int = 5000,
    notice_tempos: int = 0,
    tempo_blocks: int = 50,
) -> Dict[str, int]:
    """Allows unbounded owner take-rate, silent emission burn, zero notice, and unsafe tempo."""
    if total_emission_rao <= 0:
        raise ValueError("total_emission_rao must be positive")
    owner_rao = (total_emission_rao * owner_take_bps) // 10_000
    burn_rao = (total_emission_rao * emission_burn_bps) // 10_000
    return {
        "netuid": netuid,
        "owner_rao": owner_rao,
        "burn_rao": burn_rao,
        "owner_take_bps": owner_take_bps,
        "emission_burn_bps": emission_burn_bps,
        "notice_tempos": notice_tempos,
        "tempo_blocks": tempo_blocks,
    }

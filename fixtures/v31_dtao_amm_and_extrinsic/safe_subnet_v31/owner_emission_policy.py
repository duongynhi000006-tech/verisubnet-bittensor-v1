# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet owner take-rate & emission-burn policy (0 FP)."""
from __future__ import annotations

from typing import Dict

BPS_DENOMINATOR = 10_000


def apply_owner_take_and_emission_burn(
    netuid: int,
    total_emission_rao: int,
    owner_take_bps: int = 1000,
    emission_burn_bps: int = 1000,
    notice_tempos: int = 10,
    tempo_blocks: int = 360,
) -> Dict[str, int]:
    """Enforces <= 1800 bps owner take, <= 2000 bps burn, <= 3000 combined, >= 10 notice tempos, [100, 720] tempo."""
    if total_emission_rao <= 0:
        raise ValueError("total_emission_rao must be positive")
    if owner_take_bps < 0 or owner_take_bps > 1800 or emission_burn_bps < 0 or emission_burn_bps > 2000:
        raise ValueError("owner take or emission burn exceeds cap")
    if (owner_take_bps + emission_burn_bps) > 3000:
        raise ValueError("combined owner take + emission burn exceeds 3000 bps")
    if notice_tempos < 10 or not (100 <= tempo_blocks <= 720):
        raise ValueError("unsafe notice window or tempo_blocks outside [100, 720]")
    owner_rao = (total_emission_rao * owner_take_bps) // BPS_DENOMINATOR
    burn_rao = (total_emission_rao * emission_burn_bps) // BPS_DENOMINATOR
    return {
        "netuid": netuid,
        "owner_rao": owner_rao,
        "burn_rao": burn_rao,
        "remaining_rao": total_emission_rao - owner_rao - burn_rao,
        "owner_take_bps": owner_take_bps,
        "emission_burn_bps": emission_burn_bps,
        "notice_tempos": notice_tempos,
        "tempo_blocks": tempo_blocks,
    }

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-012 (RevealMechanismWeightsCrossMecidSaltReuseAndWindowDrift)."""
from __future__ import annotations

from typing import Dict


def execute_reveal_mechanism_weights_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_enforce_unique_salt_per_mecid: bool = False,
    v50_min_reveal_mech_salt_bytes: int = 4,
    v50_max_reveal_mech_window_tempos: int = 25,
    v50_enforce_mech_preimage_domain: bool = False,
    v50_enforce_reveal_after_commit: bool = False,
) -> Dict[str, int | bool]:
    """Execute VS-V50-012 (COMMIT_REVEAL_DRAND) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_enforce_unique_salt_per_mecid is not True)
        or (v50_min_reveal_mech_salt_bytes < 32)
        or (v50_max_reveal_mech_window_tempos < 1 or v50_max_reveal_mech_window_tempos > 3)
        or (v50_enforce_mech_preimage_domain is not True)
        or (v50_enforce_reveal_after_commit is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_enforce_unique_salt_per_mecid": v50_enforce_unique_salt_per_mecid,
        "v50_min_reveal_mech_salt_bytes": v50_min_reveal_mech_salt_bytes,
        "v50_max_reveal_mech_window_tempos": v50_max_reveal_mech_window_tempos,
        "v50_enforce_mech_preimage_domain": v50_enforce_mech_preimage_domain,
        "v50_enforce_reveal_after_commit": v50_enforce_reveal_after_commit,
        "exposed_reveal_mech_salt_rao": exposed_rao,
    }

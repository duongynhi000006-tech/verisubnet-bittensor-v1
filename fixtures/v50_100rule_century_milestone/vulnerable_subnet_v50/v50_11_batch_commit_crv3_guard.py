#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-011 (BatchCommitCrv3WeightsNetuidBindCiphertextCapAndRoundBounds)."""
from __future__ import annotations

from typing import Dict


def submit_batch_commit_crv3_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_enforce_crv3_item_netuid_bind: bool = False,
    v50_max_crv3_ciphertext_bytes: int = 65536,
    v50_max_crv3_batch_cardinality: int = 256,
    v50_max_crv3_reveal_round_lead: int = 500000,
    v50_min_batch_crv3_rate_limit_blks: int = 0,
) -> Dict[str, int | bool]:
    """Execute VS-V50-011 (COMMIT_REVEAL_DRAND) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_enforce_crv3_item_netuid_bind is not True)
        or (v50_max_crv3_ciphertext_bytes <= 0 or v50_max_crv3_ciphertext_bytes > 1024)
        or (v50_max_crv3_batch_cardinality <= 0 or v50_max_crv3_batch_cardinality > 16)
        or (v50_max_crv3_reveal_round_lead < 1 or v50_max_crv3_reveal_round_lead > 1000)
        or (v50_min_batch_crv3_rate_limit_blks < 100)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_enforce_crv3_item_netuid_bind": v50_enforce_crv3_item_netuid_bind,
        "v50_max_crv3_ciphertext_bytes": v50_max_crv3_ciphertext_bytes,
        "v50_max_crv3_batch_cardinality": v50_max_crv3_batch_cardinality,
        "v50_max_crv3_reveal_round_lead": v50_max_crv3_reveal_round_lead,
        "v50_min_batch_crv3_rate_limit_blks": v50_min_batch_crv3_rate_limit_blks,
        "exposed_batch_crv3_rao": exposed_rao,
    }

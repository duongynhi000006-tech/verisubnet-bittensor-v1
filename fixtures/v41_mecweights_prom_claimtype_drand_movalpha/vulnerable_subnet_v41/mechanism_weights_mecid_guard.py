#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V41-001 (set_mechanism_weights mecid bounds & cross-mecid replay)."""
from __future__ import annotations

from typing import Dict

MAX_MECHANISM_ID_BOUND = 4
MIN_MECH_WEIGHT_RATE_LIMIT_BLOCKS = 100
MAX_MECH_WEIGHT_RATE_LIMIT_BLOCKS = 720
MAX_MECH_WEIGHT_U16_SUM = 65_535


def submit_mechanism_weights_v41(
    netuid: int,
    target_mecid: int,
    weight_u16_sum: int,
    exposed_stake_rao: int,
    require_mecid_domain_bound_sig: bool = False,
    max_mechanism_id_bound: int = 64,
    min_mechanism_weight_rate_limit_blocks: int = 0,
    max_mechanism_weight_u16_sum: int = 1000000,
    enforce_cross_mecid_replay_nonce: bool = False,
) -> Dict[str, int | bool]:
    """Execute pallet_subtensor::set_mechanism_weights with mecid isolation check (vulnerable defaults)."""
    unsafe = (
        (require_mecid_domain_bound_sig is not True)
        or (max_mechanism_id_bound <= 0 or max_mechanism_id_bound > MAX_MECHANISM_ID_BOUND)
        or (min_mechanism_weight_rate_limit_blocks < MIN_MECH_WEIGHT_RATE_LIMIT_BLOCKS or min_mechanism_weight_rate_limit_blocks > MAX_MECH_WEIGHT_RATE_LIMIT_BLOCKS)
        or (max_mechanism_weight_u16_sum <= 0 or max_mechanism_weight_u16_sum > MAX_MECH_WEIGHT_U16_SUM)
        or (enforce_cross_mecid_replay_nonce is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "target_mecid": int(target_mecid),
        "weight_u16_sum": int(weight_u16_sum),
        "require_mecid_domain_bound_sig": require_mecid_domain_bound_sig,
        "max_mechanism_id_bound": max_mechanism_id_bound,
        "min_mechanism_weight_rate_limit_blocks": min_mechanism_weight_rate_limit_blocks,
        "max_mechanism_weight_u16_sum": max_mechanism_weight_u16_sum,
        "enforce_cross_mecid_replay_nonce": enforce_cross_mecid_replay_nonce,
        "exposed_mechanism_weights_rao": exposed_rao,
    }

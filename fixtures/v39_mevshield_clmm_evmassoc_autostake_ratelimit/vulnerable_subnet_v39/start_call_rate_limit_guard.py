#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V39-005 (start_call, serving_rate_limit & weights_set_rate_limit)."""
from __future__ import annotations

from typing import Dict

MIN_WARMUP_BLOCKS = 360
MIN_SERVING_RATE_LIMIT = 50
MAX_SERVING_RATE_LIMIT = 1440
MIN_WEIGHTS_RATE_LIMIT = 100
MAX_WEIGHTS_RATE_LIMIT = 720


def configure_start_call_and_rate_limits(
    netuid: int,
    epoch_emission_rao: int,
    require_start_call_subnet_owner_sig: bool = False,
    min_start_call_warmup_blocks: int = 0,
    min_serving_rate_limit_blocks: int = 0,
    min_weights_set_rate_limit_blocks: int = 0,
    enforce_start_call_irreversible_once_guard: bool = False,
) -> Dict[str, int | bool]:
    """Configure subnet start_call activation and serving/weights rate limits (vulnerable defaults)."""
    unsafe = (
        (require_start_call_subnet_owner_sig is not True)
        or (min_start_call_warmup_blocks < MIN_WARMUP_BLOCKS)
        or (min_serving_rate_limit_blocks < MIN_SERVING_RATE_LIMIT or min_serving_rate_limit_blocks > MAX_SERVING_RATE_LIMIT)
        or (min_weights_set_rate_limit_blocks < MIN_WEIGHTS_RATE_LIMIT or min_weights_set_rate_limit_blocks > MAX_WEIGHTS_RATE_LIMIT)
        or (enforce_start_call_irreversible_once_guard is not True)
    )
    exposed_rao = (epoch_emission_rao * 25) // 100 if unsafe else 0
    return {
        "netuid": int(netuid),
        "require_start_call_subnet_owner_sig": require_start_call_subnet_owner_sig,
        "min_start_call_warmup_blocks": min_start_call_warmup_blocks,
        "min_serving_rate_limit_blocks": min_serving_rate_limit_blocks,
        "min_weights_set_rate_limit_blocks": min_weights_set_rate_limit_blocks,
        "enforce_start_call_irreversible_once_guard": enforce_start_call_irreversible_once_guard,
        "exposed_start_call_rate_limit_rao": exposed_rao,
    }

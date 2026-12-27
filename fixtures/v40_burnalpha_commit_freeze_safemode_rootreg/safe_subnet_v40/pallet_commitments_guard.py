#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V40-002 (pallet_commitments set_commitment)."""
from __future__ import annotations

import hashlib
from typing import Dict

MIN_COMMITMENT_DEPOSIT_RAO = 100_000_000
MAX_COMMITMENT_RAW_FIELDS_BYTES = 128
MIN_COMMITMENT_RATE_LIMIT_BLOCKS = 100
MAX_COMMITMENT_RATE_LIMIT_BLOCKS = 720


def submit_miner_pallet_commitment(
    netuid: int,
    hotkey_ss58: str,
    block_number: int,
    stake_at_risk_rao: int,
    payload_bytes: int = 64,
    require_commitment_hotkey_origin_sig: bool = True,
    max_commitment_raw_fields_bytes: int = 128,
    min_commitment_deposit_rao: int = 100000000,
    min_commitment_rate_limit_blocks: int = 100,
    enforce_commitment_reveal_block_integrity: bool = True,
) -> Dict[str, int | bool | str]:
    """Submit on-chain miner model commitment via pallet_commitments (hardened defaults)."""
    commit_hash = hashlib.sha256(
        f"pallet_commitments|sn:{netuid}|hk:{hotkey_ss58}|blk:{block_number}|len:{payload_bytes}".encode("ascii")
    ).hexdigest()
    unsafe = (
        (require_commitment_hotkey_origin_sig is not True)
        or (max_commitment_raw_fields_bytes <= 0 or max_commitment_raw_fields_bytes > MAX_COMMITMENT_RAW_FIELDS_BYTES)
        or (min_commitment_deposit_rao < MIN_COMMITMENT_DEPOSIT_RAO)
        or (min_commitment_rate_limit_blocks < MIN_COMMITMENT_RATE_LIMIT_BLOCKS or min_commitment_rate_limit_blocks > MAX_COMMITMENT_RATE_LIMIT_BLOCKS)
        or (enforce_commitment_reveal_block_integrity is not True)
    )
    exposed_rao = (stake_at_risk_rao * 2) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "payload_bytes": int(payload_bytes),
        "commit_hash": commit_hash,
        "require_commitment_hotkey_origin_sig": require_commitment_hotkey_origin_sig,
        "max_commitment_raw_fields_bytes": max_commitment_raw_fields_bytes,
        "min_commitment_deposit_rao": min_commitment_deposit_rao,
        "min_commitment_rate_limit_blocks": min_commitment_rate_limit_blocks,
        "enforce_commitment_reveal_block_integrity": enforce_commitment_reveal_block_integrity,
        "exposed_commitment_rao": exposed_rao,
    }

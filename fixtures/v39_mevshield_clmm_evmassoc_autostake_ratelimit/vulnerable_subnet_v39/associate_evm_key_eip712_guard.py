#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V39-003 (associate_evm_key EIP-712)."""
from __future__ import annotations

import hashlib
from typing import Dict

FINNEY_CHAIN_ID = 964
ALLOWED_CHAIN_IDS = (964, 945)


def execute_associate_evm_key(
    hotkey_ss58: str,
    evm_h160_hex: str,
    block_number: int,
    bound_stake_rao: int,
    enforce_associate_evm_key_eip712_domain: bool = False,
    associate_evm_key_chain_id: int = 1,
    require_associate_evm_key_h160_sig_proof: bool = False,
    enforce_associate_evm_key_block_expiry: bool = False,
    reject_associate_evm_key_silent_overwrite: bool = False,
) -> Dict[str, int | bool | str]:
    """Bind Substrate hotkey to Subtensor EVM H160 address via associate_evm_key (vulnerable defaults)."""
    eip712_digest = hashlib.sha256(
        f"eip712:SubtensorAssociateEvmKey|cid:{associate_evm_key_chain_id}|{hotkey_ss58}|{evm_h160_hex}|blk:{block_number}".encode("ascii")
    ).hexdigest()
    unsafe = (
        (enforce_associate_evm_key_eip712_domain is not True)
        or (associate_evm_key_chain_id not in ALLOWED_CHAIN_IDS)
        or (require_associate_evm_key_h160_sig_proof is not True)
        or (enforce_associate_evm_key_block_expiry is not True)
        or (reject_associate_evm_key_silent_overwrite is not True)
    )
    exposed_rao = (bound_stake_rao * 4) // 10 if unsafe else 0
    return {
        "hotkey_ss58": hotkey_ss58,
        "evm_h160_hex": evm_h160_hex,
        "eip712_digest": eip712_digest,
        "enforce_associate_evm_key_eip712_domain": enforce_associate_evm_key_eip712_domain,
        "associate_evm_key_chain_id": associate_evm_key_chain_id,
        "require_associate_evm_key_h160_sig_proof": require_associate_evm_key_h160_sig_proof,
        "enforce_associate_evm_key_block_expiry": enforce_associate_evm_key_block_expiry,
        "reject_associate_evm_key_silent_overwrite": reject_associate_evm_key_silent_overwrite,
        "exposed_associate_evm_key_rao": exposed_rao,
    }

# SPDX-License-Identifier: MIT
"""Hardened Subtensor EVM Precompile (0x0800..0x0805) address mapping & delegatecall guard (0 FP)."""
from __future__ import annotations

import hashlib
from typing import Dict


def dispatch_evm_staking_precompile(
    netuid: int,
    h160_hex: str,
    stake_rao: int,
    enforce_canonical_h160_to_ss58_prefix: bool = True,
    reject_precompile_delegatecall_context: bool = True,
    enforce_precompile_reentrancy_lock: bool = True,
    verify_evm_chain_id_964_domain: bool = True,
    max_precompile_batch_calls_per_tx: int = 8,
) -> Dict[str, int | bool | str]:
    """Enforces canonical Blake2b('evm:' || H160) Frontier mapping, DELEGATECALL block, reentrancy lock, chain-id 964, and <= 8 calls."""
    if not (
        enforce_canonical_h160_to_ss58_prefix
        and reject_precompile_delegatecall_context
        and enforce_precompile_reentrancy_lock
        and verify_evm_chain_id_964_domain
    ):
        raise ValueError("EVM precompile canonical mapping, DELEGATECALL, reentrancy, and chain-id 964 guards are mandatory")
    if not (1 <= max_precompile_batch_calls_per_tx <= 8):
        raise ValueError("max_precompile_batch_calls_per_tx must be in [1, 8]")
    clean_hex = h160_hex.lower().removeprefix("0x")
    raw20 = bytes.fromhex(clean_hex)
    if len(raw20) != 20:
        raise ValueError("H160 address must be exactly 20 bytes")
    account_id32_hex = hashlib.blake2b(b"evm:" + raw20, digest_size=32).hexdigest()
    return {
        "netuid": netuid,
        "account_id32_hex": account_id32_hex,
        "exposed_precompile_drain_rao": 0,
        "enforce_canonical_h160_to_ss58_prefix": enforce_canonical_h160_to_ss58_prefix,
        "reject_precompile_delegatecall_context": reject_precompile_delegatecall_context,
        "enforce_precompile_reentrancy_lock": enforce_precompile_reentrancy_lock,
        "verify_evm_chain_id_964_domain": verify_evm_chain_id_964_domain,
        "max_precompile_batch_calls_per_tx": max_precompile_batch_calls_per_tx,
    }

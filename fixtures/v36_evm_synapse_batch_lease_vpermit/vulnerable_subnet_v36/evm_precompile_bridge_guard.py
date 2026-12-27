# SPDX-License-Identifier: MIT
"""Vulnerable Subtensor EVM Precompile (0x0800..0x0805) address mapping & delegatecall guard (VS-V36-001 fixture)."""
from __future__ import annotations

import hashlib
from typing import Dict


def dispatch_evm_staking_precompile(
    netuid: int,
    h160_hex: str,
    stake_rao: int,
    enforce_canonical_h160_to_ss58_prefix: bool = False,
    reject_precompile_delegatecall_context: bool = False,
    enforce_precompile_reentrancy_lock: bool = False,
    verify_evm_chain_id_964_domain: bool = False,
    max_precompile_batch_calls_per_tx: int = 64,
) -> Dict[str, int | bool | str]:
    """Permits H160 zero-pad truncation collisions, DELEGATECALL spoofing, cross-VM reentrancy, and wrong chain-id replay."""
    clean_hex = h160_hex.lower().removeprefix("0x")
    raw20 = bytes.fromhex(clean_hex)
    if enforce_canonical_h160_to_ss58_prefix:
        account_id32_hex = hashlib.blake2b(b"evm:" + raw20, digest_size=32).hexdigest()
    else:
        account_id32_hex = (raw20 + (b"\x00" * 12)).hex()
    guarded = (
        enforce_canonical_h160_to_ss58_prefix
        and reject_precompile_delegatecall_context
        and enforce_precompile_reentrancy_lock
        and verify_evm_chain_id_964_domain
        and 1 <= max_precompile_batch_calls_per_tx <= 8
    )
    exposed_precompile_drain_rao = 0 if guarded else max(0, stake_rao)
    return {
        "netuid": netuid,
        "account_id32_hex": account_id32_hex,
        "exposed_precompile_drain_rao": exposed_precompile_drain_rao,
        "enforce_canonical_h160_to_ss58_prefix": enforce_canonical_h160_to_ss58_prefix,
        "reject_precompile_delegatecall_context": reject_precompile_delegatecall_context,
        "enforce_precompile_reentrancy_lock": enforce_precompile_reentrancy_lock,
        "verify_evm_chain_id_964_domain": verify_evm_chain_id_964_domain,
        "max_precompile_batch_calls_per_tx": max_precompile_batch_calls_per_tx,
    }

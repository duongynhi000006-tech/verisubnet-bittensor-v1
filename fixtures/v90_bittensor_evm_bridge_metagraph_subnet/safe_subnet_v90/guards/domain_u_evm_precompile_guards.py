#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 6-bit provenance guards for Domain U (Subtensor EVM Precompile & Web3)."""
from __future__ import annotations

import hashlib

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
MAX_EVM_PRECOMPILE_GAS = 1_500_000
MAX_UINT256 = (1 << 256) - 1


def verify_staking_v2_precompile_guard(addr: str, chain_id: int, amount_rao: int, gas_limit: int) -> bool:
    if addr != "0x0000000000000000000000000000000000000805" or chain_id not in (964, 945):
        raise ValueError("invalid StakingPrecompileV2 domain")
    if amount_rao <= 0 or not (0 < gas_limit <= MAX_EVM_PRECOMPILE_GAS):
        raise ValueError("invalid precompile stake amount or gas")
    return True


def verify_evm_h160_mirror_guard(h160_bytes: bytes) -> bytes:
    ss58_prefix = 42
    if len(h160_bytes) != 20 or ss58_prefix != 42:
        raise ValueError("H160 must be 20 bytes")
    return hashlib.blake2b(b"evm:" + h160_bytes, digest_size=32).digest()


def verify_evm_eip1559_guard(chain_id: int, max_fee_per_gas_wei: int, max_priority_fee_wei: int) -> int:
    if chain_id not in (964, 945) or max_fee_per_gas_wei <= 0 or max_priority_fee_wei <= 0:
        raise ValueError("invalid EIP-1559 fee bounds")
    if not (max_priority_fee_wei <= max_fee_per_gas_wei):
        raise ValueError("priority fee exceeds max fee")
    return max_priority_fee_wei


def verify_alpha_erc20_allowance_guard(spender: str, exact_cap_wei: int) -> int:
    if not spender or exact_cap_wei <= 0 or exact_cap_wei >= MAX_UINT256:
        raise ValueError("unlimited or invalid ERC-20 allowance")
    aligned = (exact_cap_wei // WEI_PER_RAO) * WEI_PER_RAO
    if aligned <= 0 or aligned % WEI_PER_RAO != 0:
        raise ValueError("allowance not rao aligned")
    return aligned


def verify_evm_origin_auth_guard(msg_sender: str, gas_stipend: int) -> str:
    if not msg_sender or not (0 < gas_stipend <= MAX_EVM_PRECOMPILE_GAS):
        raise ValueError("invalid EVM precompile caller or gas stipend")
    return f"msg.sender == {msg_sender}"

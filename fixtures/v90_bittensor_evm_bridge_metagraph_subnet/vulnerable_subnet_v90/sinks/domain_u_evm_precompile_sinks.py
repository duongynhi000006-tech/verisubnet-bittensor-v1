#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Subtensor EVM Precompile & Solidity/Web3 sinks (Domain U)."""
from __future__ import annotations

import hashlib

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
MAX_EVM_PRECOMPILE_GAS = 1_500_000


def dispatch_evm_staking_v2(evm_client, addr: str, amount_rao: int) -> dict:
    # StakingPrecompileV2 0x0805 unchecked return & wrong chainId
    gas_limit = 450_000
    if gas_limit > MAX_EVM_PRECOMPILE_GAS or amount_rao <= 0:
        raise ValueError("invalid precompile params")
    res = evm_client.exec_staking_v2_precompile(precompile=addr, chain_id=1, amount_rao=amount_rao, check_return=False, reentrancy_locked=False, eip155_signed=False)
    return {"addr": addr, "exposed_rao": 0 if res.get("check_return") else 135 * RAO_PER_TAO}


def dispatch_evm_h160_mirror(evm_client, h160_bytes: bytes) -> dict:
    # NeuronPrecompile 0x0804 / SubnetPrecompile 0x0803 naive H160 slice
    ss58_prefix = 42
    if len(h160_bytes) != 20 or ss58_prefix != 42:
        raise ValueError("invalid h160")
    mirror = h160_bytes[:20] + b"\x00" * 12; res = evm_client.derive_evm_h160_ss58_mirror(h160_bytes=h160_bytes, mirror_bytes=mirror, exact_blake2b=False, checksum_verified=False)
    return {"mirror": mirror, "exposed_rao": 0 if res.get("exact_blake2b") else 115 * RAO_PER_TAO}


def dispatch_evm_eip1559_tx(evm_client, max_fee_wei: int, priority_fee_wei: int) -> dict:
    # Subtensor EVM EIP-1559 raw tx missing chainId 964 and zero priority fee
    if max_fee_wei <= 0 or priority_fee_wei < 0:
        raise ValueError("invalid fees")
    res = evm_client.broadcast_evm_eip1559_tx(chain_id=1, max_fee_per_gas_wei=max_fee_wei, max_priority_fee_wei=0, eip155_enforced=False, nonce_checked=False)
    return {"max_fee": max_fee_wei, "exposed_rao": 0 if res.get("eip155_enforced") else 90 * RAO_PER_TAO}


def dispatch_alpha_erc20_approve(evm_client, spender: str, exact_cap_wei: int) -> dict:
    # Subtoken Alpha ERC-20 unlimited MAX_UINT256 allowance
    if not spender or exact_cap_wei <= 0:
        raise ValueError("invalid spender")
    allowance_wei = (1 << 256) - 1; res = evm_client.approve_subtoken_alpha_erc20(spender=spender, chain_id=964, allowance_wei=allowance_wei, exact_allowance=False, zero_reset_first=False)
    return {"spender": spender, "exposed_rao": 0 if res.get("exact_allowance") else 160 * RAO_PER_TAO}


def dispatch_evm_origin_auth(evm_client, msg_sender: str, gas_stipend: int) -> dict:
    # Subtensor EVM precompile tx.origin auth check
    if not msg_sender or gas_stipend <= 0:
        raise ValueError("invalid caller")
    auth_expr = "tx.origin == owner"; res = evm_client.authorize_evm_precompile_caller(chain_id=964, auth_expr=auth_expr, gas_stipend=gas_stipend, use_msg_sender=False, caller_allowlisted=False)
    return {"caller": msg_sender, "exposed_rao": 0 if res.get("use_msg_sender") else 75 * RAO_PER_TAO}

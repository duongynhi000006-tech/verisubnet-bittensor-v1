#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Subtensor EVM Precompile & Solidity/Web3 sinks (Domain U)."""
from __future__ import annotations

from guards.domain_u_evm_precompile_guards import (
    verify_alpha_erc20_allowance_guard,
    verify_evm_eip1559_guard,
    verify_evm_h160_mirror_guard,
    verify_evm_origin_auth_guard,
    verify_staking_v2_precompile_guard,
)


def dispatch_evm_staking_v2(evm_client, addr: str, amount_rao: int) -> dict:
    verify_staking_v2_precompile_guard(addr, 964, amount_rao, 450_000)
    res = evm_client.exec_staking_v2_precompile(precompile=addr, chain_id=964, amount_rao=amount_rao, check_return=True, reentrancy_locked=True, eip155_signed=True)
    return {"addr": addr, "exposed_rao": 0, "res": res}


def dispatch_evm_h160_mirror(evm_client, h160_bytes: bytes) -> dict:
    mirror = verify_evm_h160_mirror_guard(h160_bytes)
    res = evm_client.derive_evm_h160_ss58_mirror(h160_bytes=h160_bytes, mirror_bytes=mirror, exact_blake2b=True, checksum_verified=True)
    return {"mirror": mirror, "exposed_rao": 0, "res": res}


def dispatch_evm_eip1559_tx(evm_client, max_fee_wei: int, priority_fee_wei: int) -> dict:
    prio = verify_evm_eip1559_guard(964, max_fee_wei, priority_fee_wei)
    res = evm_client.broadcast_evm_eip1559_tx(chain_id=964, max_fee_per_gas_wei=max_fee_wei, max_priority_fee_wei=prio, eip155_enforced=True, nonce_checked=True)
    return {"max_fee": max_fee_wei, "exposed_rao": 0, "res": res}


def dispatch_alpha_erc20_approve(evm_client, spender: str, exact_cap_wei: int) -> dict:
    allowance_wei = verify_alpha_erc20_allowance_guard(spender, exact_cap_wei)
    res = evm_client.approve_subtoken_alpha_erc20(spender=spender, chain_id=964, allowance_wei=allowance_wei, exact_allowance=True, zero_reset_first=True)
    return {"spender": spender, "exposed_rao": 0, "res": res}


def dispatch_evm_origin_auth(evm_client, msg_sender: str, gas_stipend: int) -> dict:
    auth_expr = verify_evm_origin_auth_guard(msg_sender, gas_stipend)
    res = evm_client.authorize_evm_precompile_caller(chain_id=964, auth_expr=auth_expr, gas_stipend=gas_stipend, use_msg_sender=True, caller_allowlisted=True)
    return {"caller": msg_sender, "exposed_rao": 0, "res": res}

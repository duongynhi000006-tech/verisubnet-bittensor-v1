#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet router layer (Real Subtensor Frontier EVM Precompiles & Exact Integer Rao Math)."""
from __future__ import annotations

from sinks import domain_o_evm_math_sinks

def route_evm_staking_wei_rao(evm_client, amount_wei: int, limit_price: int) -> dict:
    return domain_o_evm_math_sinks.dispatch_evm_staking_wei_rao(evm_client, amount_wei, limit_price)

def route_evm_associate_key_eip155(subtensor, netuid: int, evm_key: str, block_number: int, signature: str) -> dict:
    return domain_o_evm_math_sinks.dispatch_evm_associate_key_eip155(subtensor, netuid, evm_key, block_number, signature)

def route_evm_metagraph_staticcall(evm_client, netuid: int, gas_limit: int) -> dict:
    return domain_o_evm_math_sinks.dispatch_evm_metagraph_staticcall(evm_client, netuid, gas_limit)

def route_evm_ed25519_withdraw(evm_client, signature: str, nonce: int, seen_sig_nonces: set) -> dict:
    return domain_o_evm_math_sinks.dispatch_evm_ed25519_withdraw(evm_client, signature, nonce, seen_sig_nonces)

def route_dtao_exact_integer_rao(amm_client, tao_pool_rao: int, alpha_in_rao: int, stake_in_rao: int) -> dict:
    return domain_o_evm_math_sinks.dispatch_dtao_exact_integer_rao(amm_client, tao_pool_rao, alpha_in_rao, stake_in_rao)

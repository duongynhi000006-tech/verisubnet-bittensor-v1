#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet validator/miner entrypoints (Real Subtensor Frontier EVM Precompiles & Exact Integer Rao Math)."""
from __future__ import annotations

from routers import domain_o_evm_math_router

def handle_evm_staking_wei_rao(evm_client, amount_wei: int, limit_price: int) -> dict:
    return domain_o_evm_math_router.route_evm_staking_wei_rao(evm_client, amount_wei, limit_price)

def handle_evm_associate_key_eip155(subtensor, netuid: int, evm_key: str, block_number: int, signature: str) -> dict:
    return domain_o_evm_math_router.route_evm_associate_key_eip155(subtensor, netuid, evm_key, block_number, signature)

def handle_evm_metagraph_staticcall(evm_client, netuid: int, gas_limit: int) -> dict:
    return domain_o_evm_math_router.route_evm_metagraph_staticcall(evm_client, netuid, gas_limit)

def handle_evm_ed25519_withdraw(evm_client, signature: str, nonce: int, seen_sig_nonces: set) -> dict:
    return domain_o_evm_math_router.route_evm_ed25519_withdraw(evm_client, signature, nonce, seen_sig_nonces)

def handle_dtao_exact_integer_rao(amm_client, tao_pool_rao: int, alpha_in_rao: int, stake_in_rao: int) -> dict:
    return domain_o_evm_math_router.route_dtao_exact_integer_rao(amm_client, tao_pool_rao, alpha_in_rao, stake_in_rao)

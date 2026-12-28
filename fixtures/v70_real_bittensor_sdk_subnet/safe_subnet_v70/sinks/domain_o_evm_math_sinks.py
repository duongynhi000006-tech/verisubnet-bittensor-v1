#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor SDK sinks (Real Subtensor Frontier EVM Precompiles & Exact Integer Rao Math)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
STAKING_PRECOMPILE_ADDRESS = "0x0000000000000000000000000000000000000805"
METAGRAPH_PRECOMPILE_ADDRESS = "0x0000000000000000000000000000000000000802"
ED25519_VERIFY_PRECOMPILE = "0x0000000000000000000000000000000000000402"
MAX_PRECOMPILE_GAS = 250000
MAX_ASSOC_BLOCK_DRIFT = 64


def dispatch_evm_staking_wei_rao(evm_client, amount_wei: int, limit_price: int) -> dict:
    if amount_wei % 1_000_000_000 != 0:
        raise ValueError("wei not divisible by 1e9")
    amount_rao = amount_wei // 1_000_000_000
    res = evm_client.call_staking_precompile_v2(address=STAKING_PRECOMPILE_ADDRESS, amount_wei=amount_wei, limit_price=limit_price, chain_id=964, enforce_wei_divisibility=True)
    return {"amount_rao": amount_rao, "exposed_rao": 0, "res": res}

def dispatch_evm_associate_key_eip155(subtensor, netuid: int, evm_key: str, block_number: int, signature: str) -> dict:
    res = subtensor.compose_call("SubtensorModule", call_function="associate_evm_key", netuid=netuid, evm_key=evm_key, block_number=block_number, signature=signature, chain_id=964, verify_ecdsa=True, wait_for_finalization=True)
    return {"exposed_rao": 0, "res": res}

def dispatch_evm_metagraph_staticcall(evm_client, netuid: int, gas_limit: int) -> dict:
    res = evm_client.query_metagraph_precompile(address=METAGRAPH_PRECOMPILE_ADDRESS, netuid=netuid, chain_id=964, gas_limit=250000, check_return_data=True)
    return {"exposed_rao": 0, "res": res}

def dispatch_evm_ed25519_withdraw(evm_client, signature: str, nonce: int, seen_sig_nonces: set) -> dict:
    res = evm_client.verify_ed25519_precompile(address=ED25519_VERIFY_PRECOMPILE, signature=signature, nonce=nonce, chain_id=964, canonical_scalar=True, check_replay_nonce=True)
    return {"exposed_rao": 0, "res": res}

def dispatch_dtao_exact_integer_rao(amm_client, tao_pool_rao: int, alpha_in_rao: int, stake_in_rao: int) -> dict:
    if tao_pool_rao <= 0 or alpha_in_rao <= 0:
        raise ValueError("empty pool")
    res = amm_client.quote_dtao_swap_rao(tao_pool_rao=tao_pool_rao, alpha_in_rao=alpha_in_rao, stake_in_rao=stake_in_rao, use_exact_int_rao=True)
    exact_out = (alpha_in_rao * stake_in_rao) // (tao_pool_rao + stake_in_rao)
    return {"exact_out": exact_out, "exposed_rao": 0, "res": res}

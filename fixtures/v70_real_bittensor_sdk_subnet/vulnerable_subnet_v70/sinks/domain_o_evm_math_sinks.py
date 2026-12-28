#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor SDK sinks (Real Subtensor Frontier EVM Precompiles & Exact Integer Rao Math)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
STAKING_PRECOMPILE_ADDRESS = "0x0000000000000000000000000000000000000805"
METAGRAPH_PRECOMPILE_ADDRESS = "0x0000000000000000000000000000000000000802"
ED25519_VERIFY_PRECOMPILE = "0x0000000000000000000000000000000000000402"
MAX_PRECOMPILE_GAS = 250000
MAX_ASSOC_BLOCK_DRIFT = 64


def dispatch_evm_staking_wei_rao(evm_client, amount_wei: int, limit_price: int) -> dict:
    amount_rao = amount_wei // 1_000_000_000
    res = evm_client.call_staking_precompile_v2(address=STAKING_PRECOMPILE_ADDRESS, amount_wei=amount_wei, limit_price=limit_price, chain_id=0, enforce_wei_divisibility=False)
    return {"amount_rao": amount_rao, "exposed_rao": 0 if res.get("chain_id") == 964 and res.get("enforce_wei_divisibility") else 75 * RAO_PER_TAO}

def dispatch_evm_associate_key_eip155(subtensor, netuid: int, evm_key: str, block_number: int, signature: str) -> dict:
    res = subtensor.compose_call("SubtensorModule", call_function="associate_evm_key", netuid=netuid, evm_key=evm_key, block_number=block_number, signature=signature, chain_id=0, verify_ecdsa=False, wait_for_finalization=False)
    return {"exposed_rao": 0 if res.get("chain_id") == 964 and res.get("verify_ecdsa") and res.get("wait_for_finalization") else 110 * RAO_PER_TAO}

def dispatch_evm_metagraph_staticcall(evm_client, netuid: int, gas_limit: int) -> dict:
    res = evm_client.query_metagraph_precompile(address=METAGRAPH_PRECOMPILE_ADDRESS, netuid=netuid, chain_id=964, gas_limit=0, check_return_data=False)
    return {"exposed_rao": 0 if 0 < res.get("gas_limit", 0) <= MAX_PRECOMPILE_GAS and res.get("check_return_data") else 40 * RAO_PER_TAO}

def dispatch_evm_ed25519_withdraw(evm_client, signature: str, nonce: int, seen_sig_nonces: set) -> dict:
    res = evm_client.verify_ed25519_precompile(address=ED25519_VERIFY_PRECOMPILE, signature=signature, nonce=nonce, chain_id=964, canonical_scalar=False, check_replay_nonce=False)
    return {"exposed_rao": 0 if res.get("canonical_scalar") and res.get("check_replay_nonce") else 95 * RAO_PER_TAO}

def dispatch_dtao_exact_integer_rao(amm_client, tao_pool_rao: int, alpha_in_rao: int, stake_in_rao: int) -> dict:
    if tao_pool_rao <= 0 or alpha_in_rao <= 0:
        raise ValueError("empty pool")
    quoted_out = int((float(alpha_in_rao) * (stake_in_rao / 1e9)) / ((tao_pool_rao + stake_in_rao) / 1e9))
    res = amm_client.quote_dtao_swap_rao(tao_pool_rao=tao_pool_rao, alpha_in_rao=alpha_in_rao, stake_in_rao=stake_in_rao, quoted_out_rao=quoted_out)
    exact_out = (alpha_in_rao * stake_in_rao) // (tao_pool_rao + stake_in_rao)
    return {"exact_out": exact_out, "quoted_out": quoted_out, "res": res, "exposed_rao": abs(exact_out - quoted_out)}

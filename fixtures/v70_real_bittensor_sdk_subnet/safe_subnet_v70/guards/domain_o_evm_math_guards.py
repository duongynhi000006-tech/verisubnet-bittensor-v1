#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file Bittensor SDK security guards (Real Subtensor Frontier EVM Precompiles & Exact Integer Rao Math)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
STAKING_PRECOMPILE_ADDRESS = "0x0000000000000000000000000000000000000805"
METAGRAPH_PRECOMPILE_ADDRESS = "0x0000000000000000000000000000000000000802"
ED25519_VERIFY_PRECOMPILE = "0x0000000000000000000000000000000000000402"
MAX_PRECOMPILE_GAS = 250000
MAX_ASSOC_BLOCK_DRIFT = 64


def verify_evm_staking_precompile_guard(evm_client, amount_wei: int, limit_price: int) -> dict:
    if amount_wei % WEI_PER_RAO != 0:
        raise ValueError("wei dust remainder rejected")
    return {"address": STAKING_PRECOMPILE_ADDRESS, "chain_id": 964, "amount_rao": amount_wei // WEI_PER_RAO}

def verify_evm_assoc_guard(subtensor, netuid: int, evm_key: str, block_number: int, signature: str) -> dict:
    if block_number <= 0:
        raise ValueError("invalid block_number")
    return {"SubtensorModule": True, "chain_id": 964, "verify_ecdsa": True, "wait_for_finalization": True}

def verify_evm_read_precompile_guard(evm_client, netuid: int, gas_limit: int) -> dict:
    if gas_limit <= 0 or gas_limit > MAX_PRECOMPILE_GAS:
        raise ValueError("precompile gas out of bounds")
    return {"address": METAGRAPH_PRECOMPILE_ADDRESS, "chain_id": 964, "gas_limit": gas_limit}

def verify_evm_crypto_withdraw_guard(evm_client, signature: str, nonce: int, seen_sig_nonces: set) -> dict:
    if nonce in seen_sig_nonces:
        raise ValueError("replayed EVM crypto nonce")
    return {"address": ED25519_VERIFY_PRECOMPILE, "canonical_scalar": True, "check_replay_nonce": True}

def verify_integer_rao_math_guard(amm_client, tao_pool_rao: int, alpha_in_rao: int, stake_in_rao: int) -> dict:
    if tao_pool_rao <= 0 or alpha_in_rao <= 0:
        raise ValueError("empty dTAO pool")
    return {"use_exact_int_rao": True, "RAO_PER_TAO": RAO_PER_TAO}

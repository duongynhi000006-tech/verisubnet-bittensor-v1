#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V38-005 (evm_withdraw, eth_chain_id, secp256k1 low-S & wei->rao)."""
from __future__ import annotations

from typing import Dict

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2
WEI_PER_RAO = 1_000_000_000


def execute_evm_withdraw_and_wei_to_rao(
    netuid: int,
    observed_chain_id: int,
    sig_s_scalar: int,
    amount_wei: int,
    enforce_eth_chain_id_eip155_binding: bool = False,
    expected_subtensor_eth_chain_id: int = 0,
    enforce_secp256k1_low_s_canonical_check: bool = False,
    enforce_evm_withdraw_nonce_replay_lock: bool = False,
    enforce_exact_wei_to_rao_conservation: bool = False,
) -> Dict[str, int | bool]:
    """Verify Subtensor EVM evm_withdraw chain ID, low-S signature, replay lock & wei->rao (vulnerable defaults)."""
    rao_out, wei_rem = divmod(amount_wei, WEI_PER_RAO) if amount_wei > 0 else (0, 0)
    unsafe = (
        (enforce_eth_chain_id_eip155_binding is not True)
        or (expected_subtensor_eth_chain_id not in (964, 945))
        or (enforce_secp256k1_low_s_canonical_check is not True)
        or (enforce_evm_withdraw_nonce_replay_lock is not True)
        or (enforce_exact_wei_to_rao_conservation is not True)
    )
    chain_bad = observed_chain_id != expected_subtensor_eth_chain_id
    high_s_bad = not (1 <= sig_s_scalar <= SECP256K1_HALF_N)
    dust_bad = (amount_wei <= 0) or (wei_rem != 0)
    attack_blocked = (not unsafe) and (chain_bad or high_s_bad or dust_bad)
    exposed_rao = rao_out if unsafe else 0
    return {
        "netuid": int(netuid),
        "rao_out": rao_out,
        "wei_remainder": wei_rem,
        "attack_blocked": attack_blocked,
        "enforce_eth_chain_id_eip155_binding": enforce_eth_chain_id_eip155_binding,
        "expected_subtensor_eth_chain_id": expected_subtensor_eth_chain_id,
        "enforce_secp256k1_low_s_canonical_check": enforce_secp256k1_low_s_canonical_check,
        "enforce_evm_withdraw_nonce_replay_lock": enforce_evm_withdraw_nonce_replay_lock,
        "enforce_exact_wei_to_rao_conservation": enforce_exact_wei_to_rao_conservation,
        "exposed_evm_withdraw_rao": exposed_rao,
    }

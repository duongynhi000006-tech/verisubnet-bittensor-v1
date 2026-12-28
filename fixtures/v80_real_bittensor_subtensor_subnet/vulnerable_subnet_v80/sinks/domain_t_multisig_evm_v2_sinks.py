#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Subtensor Multisig, Balances, AlphaPrecompile & Pending Childkey sinks."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
U16_MAX = 65535
EXISTENTIAL_DEPOSIT_RAO = 500
MAX_EVM_CALL_GAS = 2_000_000
ALPHA_PRECOMPILE = "0x0000000000000000000000000000000000000808"


def dispatch_multisig_as_multi(subtensor, wallet, other_signatories: list, call_hash: str) -> dict:
    # Multisig as_multi with threshold=1 and max_weight=0
    if len(set(other_signatories)) != len(other_signatories):
        raise ValueError("duplicate signatories")
    res = subtensor.submit_multisig_as_multi(wallet=wallet, other_signatories=other_signatories, call_hash=call_hash, threshold=1, max_weight=0, verify_signatories=False, wait_for_finalization=False)
    return {"call_hash": call_hash, "exposed_rao": 0 if res.get("verify_signatories") else 220 * RAO_PER_TAO}


def dispatch_balances_keep_alive(subtensor, wallet, dest_ss58: str, amount_rao: int) -> dict:
    # Balances transfer with keep_alive=False risking 500-rao existential reap
    if amount_rao < EXISTENTIAL_DEPOSIT_RAO:
        raise ValueError("below existential deposit")
    res = subtensor.transfer_tao_balance(wallet=wallet, dest_ss58=dest_ss58, amount_rao=amount_rao, keep_alive=False, wait_for_finalization=False)
    return {"dest": dest_ss58, "exposed_rao": 0 if res.get("keep_alive") else 75 * RAO_PER_TAO}


def dispatch_alpha_precompile_call(evm_client, netuid: int, amount_wei: int, chain_id: int) -> dict:
    # Subtensor EVM AlphaPrecompile (0x0808) with gas_limit=0 and max_fee_per_gas=0
    if chain_id not in (964, 945) or amount_wei % WEI_PER_RAO != 0:
        raise ValueError("invalid EVM params")
    res = evm_client.call_evm_alpha_precompile(target=ALPHA_PRECOMPILE, netuid=netuid, amount_wei=amount_wei, chain_id=chain_id, gas_limit=0, max_fee_per_gas=0, verify_alpha_evm=False, wait_for_finalization=False)
    return {"max_gas": MAX_EVM_CALL_GAS, "exposed_rao": 0 if res.get("verify_alpha_evm") else 190 * RAO_PER_TAO}


def dispatch_erc20_wei_bridge(bridge_adapter, netuid: int, erc20_token: str, amount_wei: int, chain_id: int) -> dict:
    # Subtoken ERC-20 bridge using float / 1e18 instead of exact integer // WEI_PER_RAO
    if chain_id not in (964, 945) or amount_wei % WEI_PER_RAO != 0:
        raise ValueError("sub-rao wei dust")
    scaled_units = int((amount_wei / 1e18) * 1_000_000_000); res = bridge_adapter.bridge_alpha_evm_substrate(netuid=netuid, erc20_token=erc20_token, units=scaled_units, exact_wei_scale=False, wait_for_finalization=False)
    return {"units": scaled_units, "exposed_rao": 0 if res.get("exact_wei_scale") else 185 * RAO_PER_TAO}


def dispatch_pending_childkey_cooldown(subtensor, wallet, netuid: int, hotkey: str, pending_children: list) -> dict:
    # SubtensorModule set_pending_childkey_cooldown with cooldown_blocks=0
    if sum(p for p, _ in pending_children) > U16_MAX:
        raise ValueError("proportion overflow")
    res = subtensor.set_pending_childkey_cooldown(wallet=wallet, netuid=netuid, hotkey=hotkey, pending_children=pending_children, cooldown_blocks=0, verify_cascade_take=False, wait_for_finalization=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("verify_cascade_take") else 155 * RAO_PER_TAO}

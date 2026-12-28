#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Subtensor Multisig, Balances, AlphaPrecompile & Pending Childkey sinks."""
from __future__ import annotations

from guards.domain_t_multisig_evm_v2_guards import (
    ALPHA_PRECOMPILE,
    verify_alpha_precompile_guard,
    verify_erc20_bridge_guard,
    verify_keep_alive_guard,
    verify_multisig_as_multi_guard,
    verify_pending_childkey_guard,
)


def dispatch_multisig_as_multi(subtensor, wallet, other_signatories: list, call_hash: str) -> dict:
    verify_multisig_as_multi_guard(3, other_signatories, 1_000_000_000, call_hash)
    res = subtensor.submit_multisig_as_multi(wallet=wallet, other_signatories=other_signatories, call_hash=call_hash, threshold=3, max_weight=1_000_000_000, verify_signatories=True, wait_for_finalization=True)
    return {"call_hash": call_hash, "exposed_rao": 0, "res": res}


def dispatch_balances_keep_alive(subtensor, wallet, dest_ss58: str, amount_rao: int) -> dict:
    verify_keep_alive_guard(dest_ss58, amount_rao)
    res = subtensor.transfer_tao_balance(wallet=wallet, dest_ss58=dest_ss58, amount_rao=amount_rao, keep_alive=True, wait_for_finalization=True)
    return {"dest": dest_ss58, "exposed_rao": 0, "res": res}


def dispatch_alpha_precompile_call(evm_client, netuid: int, amount_wei: int, chain_id: int) -> dict:
    verify_alpha_precompile_guard(chain_id, 300_000, 10_000_000_000, amount_wei)
    res = evm_client.call_evm_alpha_precompile(target=ALPHA_PRECOMPILE, netuid=netuid, amount_wei=amount_wei, chain_id=chain_id, gas_limit=300000, max_fee_per_gas=10_000_000_000, verify_alpha_evm=True, wait_for_finalization=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_erc20_wei_bridge(bridge_adapter, netuid: int, erc20_token: str, amount_wei: int, chain_id: int) -> dict:
    scaled_units = verify_erc20_bridge_guard(chain_id, erc20_token, amount_wei)
    res = bridge_adapter.bridge_alpha_evm_substrate(netuid=netuid, erc20_token=erc20_token, units=scaled_units, exact_wei_scale=True, wait_for_finalization=True)
    return {"units": scaled_units, "exposed_rao": 0, "res": res}


def dispatch_pending_childkey_cooldown(subtensor, wallet, netuid: int, hotkey: str, pending_children: list) -> dict:
    verify_pending_childkey_guard(7200, pending_children)
    res = subtensor.set_pending_childkey_cooldown(wallet=wallet, netuid=netuid, hotkey=hotkey, pending_children=pending_children, cooldown_blocks=7200, verify_cascade_take=True, wait_for_finalization=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}

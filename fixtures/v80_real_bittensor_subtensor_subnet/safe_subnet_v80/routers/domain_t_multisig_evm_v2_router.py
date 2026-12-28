#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Router layer for Domain T (Multisig, Balances, EVM v2 & Pending Childkeys)."""
from __future__ import annotations

from sinks.domain_t_multisig_evm_v2_sinks import (
    dispatch_alpha_precompile_call,
    dispatch_balances_keep_alive,
    dispatch_erc20_wei_bridge,
    dispatch_multisig_as_multi,
    dispatch_pending_childkey_cooldown,
)


def route_multisig_as_multi(subtensor, wallet, other_signatories: list, call_hash: str) -> dict:
    return dispatch_multisig_as_multi(subtensor, wallet, other_signatories, call_hash)


def route_balances_keep_alive(subtensor, wallet, dest_ss58: str, amount_rao: int) -> dict:
    return dispatch_balances_keep_alive(subtensor, wallet, dest_ss58, amount_rao)


def route_alpha_precompile_call(evm_client, netuid: int, amount_wei: int, chain_id: int) -> dict:
    return dispatch_alpha_precompile_call(evm_client, netuid, amount_wei, chain_id)


def route_erc20_wei_bridge(bridge_adapter, netuid: int, erc20_token: str, amount_wei: int, chain_id: int) -> dict:
    return dispatch_erc20_wei_bridge(bridge_adapter, netuid, erc20_token, amount_wei, chain_id)


def route_pending_childkey_cooldown(subtensor, wallet, netuid: int, hotkey: str, pending_children: list) -> dict:
    return dispatch_pending_childkey_cooldown(subtensor, wallet, netuid, hotkey, pending_children)

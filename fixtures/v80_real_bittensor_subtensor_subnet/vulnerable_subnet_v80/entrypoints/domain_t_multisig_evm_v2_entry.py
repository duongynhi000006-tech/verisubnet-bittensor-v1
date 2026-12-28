#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Entrypoint layer for Domain T (Multisig, Balances, EVM v2 & Pending Childkeys)."""
from __future__ import annotations

from routers.domain_t_multisig_evm_v2_router import (
    route_alpha_precompile_call,
    route_balances_keep_alive,
    route_erc20_wei_bridge,
    route_multisig_as_multi,
    route_pending_childkey_cooldown,
)


def handle_multisig_as_multi(subtensor, wallet, other_signatories: list, call_hash: str) -> dict:
    return route_multisig_as_multi(subtensor, wallet, other_signatories, call_hash)


def handle_balances_keep_alive(subtensor, wallet, dest_ss58: str, amount_rao: int) -> dict:
    return route_balances_keep_alive(subtensor, wallet, dest_ss58, amount_rao)


def handle_alpha_precompile_call(evm_client, netuid: int, amount_wei: int, chain_id: int) -> dict:
    return route_alpha_precompile_call(evm_client, netuid, amount_wei, chain_id)


def handle_erc20_wei_bridge(bridge_adapter, netuid: int, erc20_token: str, amount_wei: int, chain_id: int) -> dict:
    return route_erc20_wei_bridge(bridge_adapter, netuid, erc20_token, amount_wei, chain_id)


def handle_pending_childkey_cooldown(subtensor, wallet, netuid: int, hotkey: str, pending_children: list) -> dict:
    return route_pending_childkey_cooldown(subtensor, wallet, netuid, hotkey, pending_children)

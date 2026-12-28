#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened entrypoint layer for Domain U (Subtensor EVM Precompile & Solidity/Web3 Security)."""
from __future__ import annotations

from routers.domain_u_evm_precompile_router import (
    route_alpha_erc20_approve,
    route_evm_eip1559_tx,
    route_evm_h160_mirror,
    route_evm_origin_auth,
    route_evm_staking_v2,
)


def handle_evm_staking_v2(evm_client, addr: str, amount_rao: int) -> dict:
    return route_evm_staking_v2(evm_client, addr, amount_rao)


def handle_evm_h160_mirror(evm_client, h160_bytes: bytes) -> dict:
    return route_evm_h160_mirror(evm_client, h160_bytes)


def handle_evm_eip1559_tx(evm_client, max_fee_wei: int, priority_fee_wei: int) -> dict:
    return route_evm_eip1559_tx(evm_client, max_fee_wei, priority_fee_wei)


def handle_alpha_erc20_approve(evm_client, spender: str, exact_cap_wei: int) -> dict:
    return route_alpha_erc20_approve(evm_client, spender, exact_cap_wei)


def handle_evm_origin_auth(evm_client, msg_sender: str, gas_stipend: int) -> dict:
    return route_evm_origin_auth(evm_client, msg_sender, gas_stipend)

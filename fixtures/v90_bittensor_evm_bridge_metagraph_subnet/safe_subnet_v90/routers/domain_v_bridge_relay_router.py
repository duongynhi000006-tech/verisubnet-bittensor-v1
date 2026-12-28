#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened router layer for Domain V (Cross-Chain Alpha/TAO Bridge Relay Security)."""
from __future__ import annotations

from sinks.domain_v_bridge_relay_sinks import (
    dispatch_bridge_breaker,
    dispatch_bridge_escrow_mint,
    dispatch_bridge_nullifier,
    dispatch_bridge_quorum,
    dispatch_bridge_relayer,
)


def route_bridge_quorum(bridge_client, domain: str, quorum_bps: int, distinct_signers: int) -> dict:
    return dispatch_bridge_quorum(bridge_client, domain, quorum_bps, distinct_signers)


def route_bridge_nullifier(bridge_client, src_chain_id: int, dst_chain_id: int, nonce: int, amount_rao: int) -> dict:
    return dispatch_bridge_nullifier(bridge_client, src_chain_id, dst_chain_id, nonce, amount_rao)


def route_bridge_escrow_mint(bridge_client, netuid: int, mint_amount_rao: int, locked_escrow_rao: int) -> dict:
    return dispatch_bridge_escrow_mint(bridge_client, netuid, mint_amount_rao, locked_escrow_rao)


def route_bridge_breaker(bridge_client, netuid: int, outflow_rao: int, max_cap_rao: int, oracle_age_blocks: int) -> dict:
    return dispatch_bridge_breaker(bridge_client, netuid, outflow_rao, max_cap_rao, oracle_age_blocks)


def route_bridge_relayer(bridge_client, recipient: str, digest: str, relayer_fee_bps: int) -> dict:
    return dispatch_bridge_relayer(bridge_client, recipient, digest, relayer_fee_bps)

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened entrypoint layer for Domain V (Cross-Chain Alpha/TAO Bridge Relay Security)."""
from __future__ import annotations

from routers.domain_v_bridge_relay_router import (
    route_bridge_breaker,
    route_bridge_escrow_mint,
    route_bridge_nullifier,
    route_bridge_quorum,
    route_bridge_relayer,
)


def handle_bridge_quorum(bridge_client, domain: str, quorum_bps: int, distinct_signers: int) -> dict:
    return route_bridge_quorum(bridge_client, domain, quorum_bps, distinct_signers)


def handle_bridge_nullifier(bridge_client, src_chain_id: int, dst_chain_id: int, nonce: int, amount_rao: int) -> dict:
    return route_bridge_nullifier(bridge_client, src_chain_id, dst_chain_id, nonce, amount_rao)


def handle_bridge_escrow_mint(bridge_client, netuid: int, mint_amount_rao: int, locked_escrow_rao: int) -> dict:
    return route_bridge_escrow_mint(bridge_client, netuid, mint_amount_rao, locked_escrow_rao)


def handle_bridge_breaker(bridge_client, netuid: int, outflow_rao: int, max_cap_rao: int, oracle_age_blocks: int) -> dict:
    return route_bridge_breaker(bridge_client, netuid, outflow_rao, max_cap_rao, oracle_age_blocks)


def handle_bridge_relayer(bridge_client, recipient: str, digest: str, relayer_fee_bps: int) -> dict:
    return route_bridge_relayer(bridge_client, recipient, digest, relayer_fee_bps)

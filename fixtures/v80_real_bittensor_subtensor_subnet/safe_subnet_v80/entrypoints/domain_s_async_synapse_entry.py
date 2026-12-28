#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Entrypoint layer for Domain S (AsyncSubtensor, Synapse, Keypair & btcli)."""
from __future__ import annotations

from routers.domain_s_async_synapse_router import (
    route_async_dendrite_gather,
    route_async_subtensor_connect,
    route_btcli_ops,
    route_synapse_deser,
    route_wallet_keypair_custody,
)


def handle_async_subtensor_connect(AsyncSubtensor, genesis_hash: str) -> dict:
    return route_async_subtensor_connect(AsyncSubtensor, genesis_hash)


def handle_synapse_deser(deserialize_synapse_payload, pickle, payload_bytes: bytes, schema_version: int) -> dict:
    return route_synapse_deser(deserialize_synapse_payload, pickle, payload_bytes, schema_version)


def handle_async_dendrite_gather(async_query_subnet_axons, asyncio, netuid: int, axons: list, coros: list, timeout_s: int) -> dict:
    return route_async_dendrite_gather(async_query_subnet_axons, asyncio, netuid, axons, coros, timeout_s)


def handle_wallet_keypair_custody(Keypair, load_validator_keypair, coldkey_path: str) -> dict:
    return route_wallet_keypair_custody(Keypair, load_validator_keypair, coldkey_path)


def handle_btcli_ops(subprocess, dispatch_btcli_stake, netuid: int) -> dict:
    return route_btcli_ops(subprocess, dispatch_btcli_stake, netuid)

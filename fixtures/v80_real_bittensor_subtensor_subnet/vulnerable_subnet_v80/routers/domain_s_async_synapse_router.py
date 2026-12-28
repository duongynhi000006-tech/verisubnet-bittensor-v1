#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Router layer for Domain S (AsyncSubtensor, Synapse, Keypair & btcli)."""
from __future__ import annotations

from sinks.domain_s_async_synapse_sinks import (
    dispatch_async_dendrite_gather,
    dispatch_async_subtensor_connect,
    dispatch_btcli_ops,
    dispatch_synapse_deser,
    dispatch_wallet_keypair_custody,
)


def route_async_subtensor_connect(AsyncSubtensor, genesis_hash: str) -> dict:
    return dispatch_async_subtensor_connect(AsyncSubtensor, genesis_hash)


def route_synapse_deser(deserialize_synapse_payload, pickle, payload_bytes: bytes, schema_version: int) -> dict:
    return dispatch_synapse_deser(deserialize_synapse_payload, pickle, payload_bytes, schema_version)


def route_async_dendrite_gather(async_query_subnet_axons, asyncio, netuid: int, axons: list, coros: list, timeout_s: int) -> dict:
    return dispatch_async_dendrite_gather(async_query_subnet_axons, asyncio, netuid, axons, coros, timeout_s)


def route_wallet_keypair_custody(Keypair, load_validator_keypair, coldkey_path: str) -> dict:
    return dispatch_wallet_keypair_custody(Keypair, load_validator_keypair, coldkey_path)


def route_btcli_ops(subprocess, dispatch_btcli_stake, netuid: int) -> dict:
    return dispatch_btcli_ops(subprocess, dispatch_btcli_stake, netuid)

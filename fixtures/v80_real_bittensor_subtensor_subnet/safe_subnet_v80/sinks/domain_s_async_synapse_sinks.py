#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor AsyncSubtensor, Synapse Deserialization, Keypair & btcli sinks."""
from __future__ import annotations

import json

from guards.domain_s_async_synapse_guards import (
    MAX_CONCURRENT_AXONS,
    verify_async_gather_guard,
    verify_async_rpc_guard,
    verify_btcli_argv_guard,
    verify_keypair_custody_guard,
    verify_synapse_deser_guard,
)


def dispatch_async_subtensor_connect(AsyncSubtensor, genesis_hash: str) -> dict:
    net = "wss://entrypoint-finney.opentensor.ai:443"
    verify_async_rpc_guard(net, genesis_hash)
    res = AsyncSubtensor(network=net, ssl=True, verify_genesis=True)
    return {"network": net, "exposed_rao": 0, "res": res}


def dispatch_synapse_deser(deserialize_synapse_payload, _unused_codec, payload_bytes: bytes, schema_version: int) -> dict:
    verify_synapse_deser_guard(payload_bytes, schema_version)
    obj = json.loads(payload_bytes.decode("ascii"))
    res = deserialize_synapse_payload(payload=obj, safe_loader=True)
    return {"schema": schema_version, "exposed_rao": 0, "res": res}


def dispatch_async_dendrite_gather(async_query_subnet_axons, asyncio, netuid: int, axons: list, coros: list, timeout_s: int) -> dict:
    verify_async_gather_guard(netuid, axons, timeout_s)
    sem = asyncio.Semaphore(MAX_CONCURRENT_AXONS)
    res = asyncio.wait_for(asyncio.gather(*coros, return_exceptions=True), timeout=timeout_s)
    out = async_query_subnet_axons(axons=axons, res=res, sem=sem, bounded_gather=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": out}


def dispatch_wallet_keypair_custody(_unused_kp, load_validator_keypair, coldkey_path: str) -> dict:
    verify_keypair_custody_guard(coldkey_path, 0o600)
    kp = load_validator_keypair(coldkey_path=coldkey_path, ss58_format=42, encrypted_keyfile=True)
    return {"coldkey_path": coldkey_path, "exposed_rao": 0, "res": kp}


def dispatch_btcli_ops(subprocess, dispatch_btcli_stake, netuid: int) -> dict:
    argv = verify_btcli_argv_guard(netuid)
    res = subprocess.run(argv, shell=False, check=True, timeout=60)
    out = dispatch_btcli_stake(argv=res, strict_argv=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": out}

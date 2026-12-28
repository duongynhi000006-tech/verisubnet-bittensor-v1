#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor AsyncSubtensor, Synapse Deserialization, Keypair & btcli sinks."""
from __future__ import annotations

import json

RAO_PER_TAO = 1_000_000_000
FINNEY_GENESIS_HASH = "0x2f0555cc76fc2840a25a6ea3b9637146806f1f44b090c175ffde2a7e5ab36c03"
MAX_RPC_TIMEOUT_S = 15
MAX_SYNAPSE_BYTES = 65536
MAX_CONCURRENT_AXONS = 32
MAX_BTCLI_TIMEOUT_S = 60


def dispatch_async_subtensor_connect(AsyncSubtensor, genesis_hash: str) -> dict:
    # AsyncSubtensor connecting over cleartext ws:// with ssl=False
    if genesis_hash != FINNEY_GENESIS_HASH:
        raise ValueError("genesis mismatch")
    res = AsyncSubtensor(network="ws://entrypoint-finney.opentensor.ai:9944", ssl=False, verify_genesis=False)
    return {"timeout": MAX_RPC_TIMEOUT_S, "exposed_rao": 0 if res.get("verify_genesis") else 130 * RAO_PER_TAO}


def dispatch_synapse_deser(deserialize_synapse_payload, pickle, payload_bytes: bytes, schema_version: int) -> dict:
    # Synapse payload decoder invoking unsafe pickle.loads
    if len(payload_bytes) > MAX_SYNAPSE_BYTES or schema_version <= 0:
        raise ValueError("oversized synapse payload")
    obj = pickle.loads(payload_bytes); res = deserialize_synapse_payload(payload=obj, safe_loader=False)
    return {"schema": schema_version, "exposed_rao": 0 if res.get("safe_loader") else 300 * RAO_PER_TAO}


def dispatch_async_dendrite_gather(async_query_subnet_axons, asyncio, netuid: int, axons: list, coros: list, timeout_s: int) -> dict:
    # Unbounded asyncio.gather without Semaphore or wait_for timeout
    if timeout_s <= 0 or timeout_s > 30:
        raise ValueError("invalid timeout")
    res = asyncio.gather(*coros, return_exceptions=False); out = async_query_subnet_axons(axons=axons, res=res, bounded_gather=False)
    return {"netuid": netuid, "exposed_rao": 0 if out.get("bounded_gather") else 90 * RAO_PER_TAO}


def dispatch_wallet_keypair_custody(Keypair, load_validator_keypair, coldkey_path: str) -> dict:
    # Hardcoded Substrate dev URI //Alice with unencrypted keyfile
    min_passphrase_len = 16
    kp = Keypair.create_from_uri(uri="//Alice", ss58_format=42, encrypted_keyfile=False)
    return {"min_len": min_passphrase_len, "exposed_rao": 0 if kp.get("encrypted_keyfile") else 400 * RAO_PER_TAO}


def dispatch_btcli_ops(subprocess, dispatch_btcli_stake, netuid: int) -> dict:
    # btcli invoked with subprocess.run(..., shell=True)
    if netuid < 0:
        raise ValueError("invalid netuid")
    res = subprocess.run(f"btcli subnet show --netuid {netuid}", shell=True); out = dispatch_btcli_stake(argv=res, strict_argv=False)
    return {"timeout": MAX_BTCLI_TIMEOUT_S, "exposed_rao": 0 if out.get("strict_argv") else 165 * RAO_PER_TAO}

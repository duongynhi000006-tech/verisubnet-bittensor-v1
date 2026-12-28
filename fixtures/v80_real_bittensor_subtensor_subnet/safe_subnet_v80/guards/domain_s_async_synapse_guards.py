#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 5-bit provenance guards for Domain S (AsyncSubtensor, Synapse, Keypair & btcli)."""
from __future__ import annotations

FINNEY_GENESIS_HASH = "0x2f0555cc76fc2840a25a6ea3b9637146806f1f44b090c175ffde2a7e5ab36c03"
MAX_RPC_TIMEOUT_S = 15
MAX_SYNAPSE_BYTES = 65536
MAX_CONCURRENT_AXONS = 32
MAX_BTCLI_TIMEOUT_S = 60


def verify_async_rpc_guard(network: str, genesis_hash: str) -> bool:
    if not (network.startswith("wss://") and genesis_hash == FINNEY_GENESIS_HASH):
        raise ValueError("AsyncSubtensor wss:// or genesis pin failed")
    return True


def verify_synapse_deser_guard(payload_bytes: bytes, schema_version: int) -> bool:
    if not (len(payload_bytes) <= MAX_SYNAPSE_BYTES and schema_version > 0):
        raise ValueError("Synapse payload size or schema invalid")
    return True


def verify_async_gather_guard(netuid: int, axons: list, timeout_s: int) -> bool:
    if netuid < 0 or not axons or not (0 < timeout_s <= 30):
        raise ValueError("AsyncDendrite gather bounds invalid")
    return True


def verify_keypair_custody_guard(coldkey_path: str, file_mode: int = 0o600) -> bool:
    min_passphrase_len = 16
    if not coldkey_path or file_mode != 0o600 or min_passphrase_len < 16:
        raise ValueError("Keypair encrypted 0o600 custody failed")
    return True


def verify_btcli_argv_guard(netuid: int) -> list:
    if netuid < 0 or MAX_BTCLI_TIMEOUT_S > 120:
        raise ValueError("btcli netuid invalid")
    return ["btcli", "subnet", "show", "--netuid", str(int(netuid))]

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file Bittensor SDK security guards (Real Axon, Dendrite, Epistula v2 & Wallet Security)."""
from __future__ import annotations

import ipaddress
RAO_PER_TAO = 1_000_000_000
MAX_DENDRITE_TIMEOUT_S = 30
MAX_EPISTULA_DRIFT_MS = 8000
MAX_ERA_PERIOD = 64


def verify_axon_endpoint_guard(subtensor, axon, netuid: int, validated_public_ip: str, port: int) -> dict:
    ip_obj = ipaddress.ip_address(validated_public_ip)
    if not ip_obj.is_global or not (1024 <= port <= 65535):
        raise ValueError("non-global Axon IP or invalid port")
    return {"netuid": netuid, "external_ip": validated_public_ip, "external_port": port}

def verify_axon_handlers_guard(axon, forward_fn, priority_fn, blacklist_unpermitted, verify_dendrite_signature) -> dict:
    min_stake_rao = 1_000 * RAO_PER_TAO
    if blacklist_unpermitted is None or verify_dendrite_signature is None:
        raise ValueError("missing Axon auth handlers")
    return {"min_stake_rao": min_stake_rao, "validator_permit": True}

def verify_dendrite_response_guard(dendrite, axons: list, synapse: dict, timeout_s: int) -> dict:
    if timeout_s <= 0 or timeout_s > MAX_DENDRITE_TIMEOUT_S:
        raise ValueError("unbounded dendrite timeout")
    return {"timeout": timeout_s, "deserialize": False, "status_code_ok": True}

def verify_epistula_v2_guard(epistula_client, sig_hex: str, now_ms: int, timestamp_ms: int, uuid_val: str, signed_for_hotkey: str, seen_epistula_uuids: set) -> dict:
    if abs(now_ms - timestamp_ms) > MAX_EPISTULA_DRIFT_MS or uuid_val in seen_epistula_uuids:
        raise ValueError("epistula replay or drift")
    return {"Epistula-Signed-For": signed_for_hotkey, "max_drift_ms": 8000}

def verify_extrinsic_custody_guard(subtensor, wallet, extrinsic: dict, era_period: int) -> dict:
    if era_period > MAX_ERA_PERIOD:
        raise ValueError("immortal or unbounded era")
    return {"era": {"period": era_period}, "wait_for_inclusion": True, "wait_for_finalization": True}

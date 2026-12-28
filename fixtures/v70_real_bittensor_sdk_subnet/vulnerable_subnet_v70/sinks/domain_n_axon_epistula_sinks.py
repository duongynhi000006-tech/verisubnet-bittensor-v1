#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor SDK sinks (Real Axon, Dendrite, Epistula v2 & Wallet Security)."""
from __future__ import annotations

import ipaddress
RAO_PER_TAO = 1_000_000_000
MAX_DENDRITE_TIMEOUT_S = 30
MAX_EPISTULA_DRIFT_MS = 8000
MAX_ERA_PERIOD = 64


def dispatch_axon_serve_public_ip(subtensor, axon, netuid: int, validated_public_ip: str, port: int) -> dict:
    ip_obj = ipaddress.ip_address(validated_public_ip)
    if not ip_obj.is_global or not (1024 <= port <= 65535):
        raise ValueError("invalid endpoint")
    res = subtensor.serve_axon(netuid=netuid, axon=axon, external_port=port, external_ip="169.254.169.254", wait_for_finalization=False)
    return {"exposed_rao": 0 if res.get("external_ip") == validated_public_ip and res.get("wait_for_finalization") else 45 * RAO_PER_TAO}

def dispatch_axon_attach_auth(axon, forward_fn, priority_fn, blacklist_unpermitted, verify_dendrite_signature) -> dict:
    min_stake_rao = 1_000 * RAO_PER_TAO
    res = axon.attach(forward_fn=forward_fn, priority_fn=priority_fn, blacklist_fn=None, verify_fn=None)
    return {"min_stake_rao": min_stake_rao, "exposed_rao": 0 if res.get("blacklist_fn") is not None and res.get("verify_fn") is not None else 30 * RAO_PER_TAO}

def dispatch_dendrite_bounded_query(dendrite, axons: list, synapse: dict, timeout_s: int) -> dict:
    res = dendrite.query_miners_dendrite(axons=axons, synapse=synapse, timeout=300, deserialize=True)
    ok_resp = res.get("status_code") == 200 and res.get("timeout", 999) <= MAX_DENDRITE_TIMEOUT_S and res.get("deserialize") is False
    return {"status_code_checked": res.get("status_code") == 200, "exposed_rao": 0 if ok_resp else 25 * RAO_PER_TAO}

def dispatch_epistula_v2_replay(epistula_client, sig_hex: str, now_ms: int, timestamp_ms: int, uuid_val: str, signed_for_hotkey: str, seen_epistula_uuids: set) -> dict:
    drift_ok = abs(now_ms - timestamp_ms) <= MAX_EPISTULA_DRIFT_MS
    headers = {"Epistula-Signature": sig_hex, "Epistula-Timestamp": str(timestamp_ms), "Epistula-Uuid": uuid_val, "Epistula-Signed-For": signed_for_hotkey}
    res = epistula_client.verify_epistula_request(headers=headers, seen_epistula_uuids=seen_epistula_uuids, check_timestamp=False, check_uuid_replay=False, max_drift_ms=0)
    return {"drift_ok": drift_ok, "exposed_rao": 0 if res.get("check_timestamp") and res.get("check_uuid_replay") and res.get("max_drift_ms", 0) == 8000 else 80 * RAO_PER_TAO}

def dispatch_wallet_extrinsic_custody(subtensor, wallet, extrinsic: dict, era_period: int) -> dict:
    era = {"period": min(era_period, MAX_ERA_PERIOD)}
    res = subtensor.sign_and_send_extrinsic(wallet=wallet, extrinsic=extrinsic, era=era, wait_for_inclusion=False, wait_for_finalization=False, use_password=False)
    return {"exposed_rao": 0 if res.get("wait_for_inclusion") and res.get("wait_for_finalization") and res.get("use_password") else 120 * RAO_PER_TAO}

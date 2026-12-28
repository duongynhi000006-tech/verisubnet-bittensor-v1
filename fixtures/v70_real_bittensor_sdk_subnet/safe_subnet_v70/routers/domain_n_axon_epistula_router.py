#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet router layer (Real Axon, Dendrite, Epistula v2 & Wallet Security)."""
from __future__ import annotations

from guards import domain_n_axon_epistula_guards
from sinks import domain_n_axon_epistula_sinks

def route_axon_serve_public_ip(subtensor, axon, netuid: int, validated_public_ip: str, port: int) -> dict:
    domain_n_axon_epistula_guards.verify_axon_endpoint_guard(subtensor, axon, netuid, validated_public_ip, port)
    return domain_n_axon_epistula_sinks.dispatch_axon_serve_public_ip(subtensor, axon, netuid, validated_public_ip, port)

def route_axon_attach_auth(axon, forward_fn, priority_fn, blacklist_unpermitted, verify_dendrite_signature) -> dict:
    domain_n_axon_epistula_guards.verify_axon_handlers_guard(axon, forward_fn, priority_fn, blacklist_unpermitted, verify_dendrite_signature)
    return domain_n_axon_epistula_sinks.dispatch_axon_attach_auth(axon, forward_fn, priority_fn, blacklist_unpermitted, verify_dendrite_signature)

def route_dendrite_bounded_query(dendrite, axons: list, synapse: dict, timeout_s: int) -> dict:
    domain_n_axon_epistula_guards.verify_dendrite_response_guard(dendrite, axons, synapse, timeout_s)
    return domain_n_axon_epistula_sinks.dispatch_dendrite_bounded_query(dendrite, axons, synapse, timeout_s)

def route_epistula_v2_replay(epistula_client, sig_hex: str, now_ms: int, timestamp_ms: int, uuid_val: str, signed_for_hotkey: str, seen_epistula_uuids: set) -> dict:
    domain_n_axon_epistula_guards.verify_epistula_v2_guard(epistula_client, sig_hex, now_ms, timestamp_ms, uuid_val, signed_for_hotkey, seen_epistula_uuids)
    return domain_n_axon_epistula_sinks.dispatch_epistula_v2_replay(epistula_client, sig_hex, now_ms, timestamp_ms, uuid_val, signed_for_hotkey, seen_epistula_uuids)

def route_wallet_extrinsic_custody(subtensor, wallet, extrinsic: dict, era_period: int) -> dict:
    domain_n_axon_epistula_guards.verify_extrinsic_custody_guard(subtensor, wallet, extrinsic, era_period)
    return domain_n_axon_epistula_sinks.dispatch_wallet_extrinsic_custody(subtensor, wallet, extrinsic, era_period)

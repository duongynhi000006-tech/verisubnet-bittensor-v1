#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Subnet validator/miner entrypoints (Real Axon, Dendrite, Epistula v2 & Wallet Security)."""
from __future__ import annotations

from routers import domain_n_axon_epistula_router

def handle_axon_serve_public_ip(subtensor, axon, netuid: int, validated_public_ip: str, port: int) -> dict:
    return domain_n_axon_epistula_router.route_axon_serve_public_ip(subtensor, axon, netuid, validated_public_ip, port)

def handle_axon_attach_auth(axon, forward_fn, priority_fn, blacklist_unpermitted, verify_dendrite_signature) -> dict:
    return domain_n_axon_epistula_router.route_axon_attach_auth(axon, forward_fn, priority_fn, blacklist_unpermitted, verify_dendrite_signature)

def handle_dendrite_bounded_query(dendrite, axons: list, synapse: dict, timeout_s: int) -> dict:
    return domain_n_axon_epistula_router.route_dendrite_bounded_query(dendrite, axons, synapse, timeout_s)

def handle_epistula_v2_replay(epistula_client, sig_hex: str, now_ms: int, timestamp_ms: int, uuid_val: str, signed_for_hotkey: str, seen_epistula_uuids: set) -> dict:
    return domain_n_axon_epistula_router.route_epistula_v2_replay(epistula_client, sig_hex, now_ms, timestamp_ms, uuid_val, signed_for_hotkey, seen_epistula_uuids)

def handle_wallet_extrinsic_custody(subtensor, wallet, extrinsic: dict, era_period: int) -> dict:
    return domain_n_axon_epistula_router.route_wallet_extrinsic_custody(subtensor, wallet, extrinsic, era_period)

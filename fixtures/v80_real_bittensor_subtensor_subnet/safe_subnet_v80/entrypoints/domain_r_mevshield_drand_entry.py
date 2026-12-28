#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Entrypoint layer for Domain R (MevShield, Drand, Commitments & Registry)."""
from __future__ import annotations

from routers.domain_r_mevshield_drand_router import (
    route_commitments_set,
    route_crv3_mech_weights,
    route_drand_pulse,
    route_mevshield_submit,
    route_subnet_identity,
)


def handle_mevshield_submit(subtensor, wallet, ciphertext: bytes, key_epoch: int, current_epoch: int, next_key_sha256: str) -> dict:
    return route_mevshield_submit(subtensor, wallet, ciphertext, key_epoch, current_epoch, next_key_sha256)


def handle_drand_pulse(subtensor, wallet, next_round: int, last_stored_round: int, bls_signature: bytes) -> dict:
    return route_drand_pulse(subtensor, wallet, next_round, last_stored_round, bls_signature)


def handle_commitments_set(subtensor, wallet, netuid: int, hotkey: str, commitment_data: bytes, reveal_blocks: int) -> dict:
    return route_commitments_set(subtensor, wallet, netuid, hotkey, commitment_data, reveal_blocks)


def handle_subnet_identity(subtensor, wallet, netuid: int, owner_coldkey: str, validated_https_url: str, github_repo: str) -> dict:
    return route_subnet_identity(subtensor, wallet, netuid, owner_coldkey, validated_https_url, github_repo)


def handle_crv3_mech_weights(subtensor, wallet, netuid: int, mechid: int, weights: list, reveal_round: int, current_drand_round: int) -> dict:
    return route_crv3_mech_weights(subtensor, wallet, netuid, mechid, weights, reveal_round, current_drand_round)

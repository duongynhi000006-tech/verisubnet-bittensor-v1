#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Router layer for Domain R (MevShield, Drand, Commitments & Registry)."""
from __future__ import annotations

from sinks.domain_r_mevshield_drand_sinks import (
    dispatch_commitments_set,
    dispatch_crv3_mech_weights,
    dispatch_drand_pulse,
    dispatch_mevshield_submit,
    dispatch_subnet_identity,
)


def route_mevshield_submit(subtensor, wallet, ciphertext: bytes, key_epoch: int, current_epoch: int, next_key_sha256: str) -> dict:
    return dispatch_mevshield_submit(subtensor, wallet, ciphertext, key_epoch, current_epoch, next_key_sha256)


def route_drand_pulse(subtensor, wallet, next_round: int, last_stored_round: int, bls_signature: bytes) -> dict:
    return dispatch_drand_pulse(subtensor, wallet, next_round, last_stored_round, bls_signature)


def route_commitments_set(subtensor, wallet, netuid: int, hotkey: str, commitment_data: bytes, reveal_blocks: int) -> dict:
    return dispatch_commitments_set(subtensor, wallet, netuid, hotkey, commitment_data, reveal_blocks)


def route_subnet_identity(subtensor, wallet, netuid: int, owner_coldkey: str, validated_https_url: str, github_repo: str) -> dict:
    return dispatch_subnet_identity(subtensor, wallet, netuid, owner_coldkey, validated_https_url, github_repo)


def route_crv3_mech_weights(subtensor, wallet, netuid: int, mechid: int, weights: list, reveal_round: int, current_drand_round: int) -> dict:
    return dispatch_crv3_mech_weights(subtensor, wallet, netuid, mechid, weights, reveal_round, current_drand_round)

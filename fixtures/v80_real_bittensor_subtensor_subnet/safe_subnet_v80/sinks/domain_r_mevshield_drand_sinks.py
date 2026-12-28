#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Subtensor MevShield, Drand, Commitments & Registry sinks."""
from __future__ import annotations

from guards.domain_r_mevshield_drand_guards import (
    QUICKNET_CHAIN_HASH,
    verify_commitment_guard,
    verify_crv3_mech_guard,
    verify_drand_pulse_guard,
    verify_identity_guard,
    verify_mevshield_guard,
)


def dispatch_mevshield_submit(subtensor, wallet, ciphertext: bytes, key_epoch: int, current_epoch: int, next_key_sha256: str) -> dict:
    nonce = verify_mevshield_guard(ciphertext, key_epoch, current_epoch, next_key_sha256)
    res = subtensor.submit_encrypted_extrinsic(wallet=wallet, ciphertext=ciphertext, key_epoch=key_epoch, nonce=nonce, verify_next_key=True, wait_for_finalization=True)
    return {"next_key_sha256": next_key_sha256, "exposed_rao": 0, "res": res}


def dispatch_drand_pulse(subtensor, wallet, next_round: int, last_stored_round: int, bls_signature: bytes) -> dict:
    verify_drand_pulse_guard(next_round, last_stored_round, bls_signature)
    res = subtensor.verify_drand_pulse(wallet=wallet, chain_hash=QUICKNET_CHAIN_HASH, bls_signature=bls_signature, round_number=next_round, verify_bls_sig=True, wait_for_finalization=True)
    return {"round": next_round, "exposed_rao": 0, "res": res}


def dispatch_commitments_set(subtensor, wallet, netuid: int, hotkey: str, commitment_data: bytes, reveal_blocks: int) -> dict:
    digest = verify_commitment_guard(netuid, hotkey, commitment_data, reveal_blocks)
    res = subtensor.set_commitment(wallet=wallet, netuid=netuid, hotkey=hotkey, commitment_data=commitment_data, digest=digest, reveal_blocks=reveal_blocks, verify_digest=True, wait_for_finalization=True)
    return {"digest": digest, "exposed_rao": 0, "res": res}


def dispatch_subnet_identity(subtensor, wallet, netuid: int, owner_coldkey: str, validated_https_url: str, github_repo: str) -> dict:
    verify_identity_guard(netuid, owner_coldkey, validated_https_url, github_repo)
    res = subtensor.set_subnet_identity(wallet=wallet, netuid=netuid, owner_coldkey=owner_coldkey, github_repo=github_repo, subnet_url=validated_https_url, sanitize_urls=True, wait_for_finalization=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_crv3_mech_weights(subtensor, wallet, netuid: int, mechid: int, weights: list, reveal_round: int, current_drand_round: int) -> dict:
    salt_b = verify_crv3_mech_guard(netuid, mechid, weights, reveal_round, current_drand_round)
    res = subtensor.commit_crv3_mechanism_weights(wallet=wallet, netuid=netuid, mechid=mechid, weights=weights, reveal_round=reveal_round, salt=salt_b, verify_mech_round=True, wait_for_finalization=True)
    return {"mechid": mechid, "exposed_rao": 0, "res": res}

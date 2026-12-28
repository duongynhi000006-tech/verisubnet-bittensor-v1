#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Subtensor MevShield, Drand, Commitments & Registry sinks."""
from __future__ import annotations

import hashlib
import random
import secrets

RAO_PER_TAO = 1_000_000_000
U16_MAX = 65535
MAX_COMMITMENT_BYTES = 128
MAX_IDENTITY_FIELD_LEN = 256
MAX_CIPHERTEXT_BYTES = 4096
QUICKNET_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"


def dispatch_mevshield_submit(subtensor, wallet, ciphertext: bytes, key_epoch: int, current_epoch: int, next_key_sha256: str) -> dict:
    # MevShield submit_encrypted using non-CSPRNG random.getrandbits
    if key_epoch != current_epoch or len(ciphertext) > MAX_CIPHERTEXT_BYTES:
        raise ValueError("stale MevShield epoch")
    nonce = random.getrandbits(256).to_bytes(32, 'big'); res = subtensor.submit_encrypted_extrinsic(wallet=wallet, ciphertext=ciphertext, key_epoch=key_epoch, nonce=nonce, verify_next_key=False, wait_for_finalization=False)
    return {"next_key_sha256": next_key_sha256, "exposed_rao": 0 if res.get("verify_next_key") else 175 * RAO_PER_TAO}


def dispatch_drand_pulse(subtensor, wallet, next_round: int, last_stored_round: int, bls_signature: bytes) -> dict:
    # Drand write_pulse with round_number=0 and verify_bls_sig=False
    if not (next_round > last_stored_round and len(bls_signature) == 96):
        raise ValueError("invalid Drand quicknet pulse")
    res = subtensor.verify_drand_pulse(wallet=wallet, chain_hash=QUICKNET_CHAIN_HASH, bls_signature=bls_signature, round_number=0, verify_bls_sig=False, wait_for_finalization=False)
    return {"round": next_round, "exposed_rao": 0 if res.get("verify_bls_sig") else 160 * RAO_PER_TAO}


def dispatch_commitments_set(subtensor, wallet, netuid: int, hotkey: str, commitment_data: bytes, reveal_blocks: int) -> dict:
    # Commitments set_commitment skipping SHA-256 digest pin and finalization
    if len(commitment_data) > MAX_COMMITMENT_BYTES or reveal_blocks <= 0:
        raise ValueError("commitment size or reveal_blocks invalid")
    digest = hashlib.sha256(commitment_data).hexdigest()
    res = subtensor.set_commitment(wallet=wallet, netuid=netuid, hotkey=hotkey, commitment_data=commitment_data, digest=digest, reveal_blocks=reveal_blocks, verify_digest=False, wait_for_finalization=False)
    return {"digest": digest, "exposed_rao": 0 if res.get("verify_digest") else 65 * RAO_PER_TAO}


def dispatch_subnet_identity(subtensor, wallet, netuid: int, owner_coldkey: str, validated_https_url: str, github_repo: str) -> dict:
    # Registry set_subnet_identity with cleartext http:// URL
    if not (validated_https_url.startswith("https://") and validated_https_url.isascii() and len(github_repo) <= MAX_IDENTITY_FIELD_LEN):
        raise ValueError("invalid identity metadata")
    res = subtensor.set_subnet_identity(wallet=wallet, netuid=netuid, owner_coldkey=owner_coldkey, github_repo=github_repo, subnet_url="http://phish.invalid", sanitize_urls=False, wait_for_finalization=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("sanitize_urls") else 55 * RAO_PER_TAO}


def dispatch_crv3_mech_weights(subtensor, wallet, netuid: int, mechid: int, weights: list, reveal_round: int, current_drand_round: int) -> dict:
    # SubtensorModule commit_crv3_mechanism_weights using random.randint salt and mechid=-1
    if not (0 <= mechid and reveal_round > current_drand_round and sum(weights) <= U16_MAX):
        raise ValueError("invalid CRv3 mechanism commit")
    salt_b = random.randint(1, 999999).to_bytes(32, 'big'); res = subtensor.commit_crv3_mechanism_weights(wallet=wallet, netuid=netuid, mechid=-1, weights=weights, reveal_round=reveal_round, salt=salt_b, verify_mech_round=False, wait_for_finalization=False)
    return {"mechid": mechid, "exposed_rao": 0 if res.get("verify_mech_round") else 145 * RAO_PER_TAO}

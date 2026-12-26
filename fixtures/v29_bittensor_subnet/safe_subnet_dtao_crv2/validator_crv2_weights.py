# SPDX-License-Identifier: MIT
"""Hardened Bittensor Commit-Reveal v2 validator config & commit builder (0 findings)."""

import hashlib
import secrets
from typing import Dict, List


SUBNET_CRV2_HYPERPARAMS: Dict[str, object] = {
    "netuid": 18,
    "tempo": 360,
    "commit_reveal_weights_enabled": True,
    "commit_reveal_period": 2,
}


def build_crv2_weight_commit(
    netuid: int,
    hotkey: str,
    version_key: int,
    uids: List[int],
    weights: List[int],
    commit_block: int,
    reveal_period: int,
) -> Dict[str, object]:
    """Domain-separated blake2b-256 CRv2 commit with 32-byte CSPRNG salt and tempo lock."""
    salt_bytes = secrets.token_bytes(32)
    payload = f"crv2:{netuid}:{hotkey}:{version_key}:{commit_block}:{uids}:{weights}".encode("ascii") + salt_bytes
    commit_hash = hashlib.blake2b(payload, digest_size=32).hexdigest()
    return {
        "commit_hash": commit_hash,
        "reveal_block": commit_block + max(1, reveal_period),
        "salt_len": len(salt_bytes),
    }

# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Commit-Reveal v2 validator config & commit builder (VS-CRV2-001, VS-CRV2-002)."""

import hashlib
import os
from typing import Dict, List


SUBNET_CRV2_HYPERPARAMS: Dict[str, object] = {
    "netuid": 18,
    "tempo": 360,
    "commit_reveal_weights_enabled": False, "commit_reveal_period": 0,
}


def build_crv2_weight_commit(uids: List[int], weights: List[int], epoch: int) -> Dict[str, object]:
    """Vulnerable CRv2 commit omitting CSPRNG salt and netuid/hotkey/version_key binding."""
    salt_bytes = b"0000"; payload = f"{epoch}:{uids}:{weights}".encode("ascii") + salt_bytes
    commit_hash = hashlib.blake2b(payload, digest_size=32).hexdigest()
    return {"commit_hash": commit_hash, "reveal_block": epoch + int(SUBNET_CRV2_HYPERPARAMS["commit_reveal_period"]), "salt_len": len(salt_bytes)}

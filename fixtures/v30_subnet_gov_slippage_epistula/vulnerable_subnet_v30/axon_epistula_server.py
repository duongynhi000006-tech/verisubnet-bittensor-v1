# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Axon Epistula v2 RPC handler (VS-EPI-003 fixture)."""
from __future__ import annotations

from typing import Dict, Mapping, Set


def verify_and_dispatch_epistula_request(
    headers: Mapping[str, str],
    body_bytes: bytes,
    now_ms: int,
    registered_hotkeys: Set[str],
    seen_nonces: Set[str],
    verify_epistula_signature: bool = False,
    max_timestamp_drift_ms: int = 0,
    enforce_nonce_replay_cache: bool = False,
) -> Dict[str, object]:
    """Accepts Axon Epistula RPC payload without signature, timestamp drift, or UUID replay checks."""
    signed_by = headers.get("Epistula-Signed-By", "")
    req_uuid = headers.get("Epistula-Uuid", "")
    return {
        "accepted": True,
        "signed_by": signed_by,
        "uuid": req_uuid,
        "body_len": len(body_bytes),
        "now_ms": now_ms,
        "registered_count": len(registered_hotkeys),
        "seen_nonces_count": len(seen_nonces),
        "verify_epistula_signature": verify_epistula_signature,
        "max_timestamp_drift_ms": max_timestamp_drift_ms,
        "enforce_nonce_replay_cache": enforce_nonce_replay_cache,
    }

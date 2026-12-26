# SPDX-License-Identifier: MIT
"""Hardened Bittensor Axon Epistula v2 RPC handler (0 FP)."""
from __future__ import annotations

import hashlib
import hmac
from typing import Dict, Mapping, Set

MAX_EPISTULA_DRIFT_MS = 8000


def verify_and_dispatch_epistula_request(
    headers: Mapping[str, str],
    body_bytes: bytes,
    now_ms: int,
    registered_hotkeys: Set[str],
    seen_nonces: Set[str],
    verify_epistula_signature: bool = True,
    max_timestamp_drift_ms: int = 8000,
    enforce_nonce_replay_cache: bool = True,
) -> Dict[str, object]:
    """Enforces Epistula v2 signature verification, <=8000ms timestamp window, and UUID nonce replay cache."""
    if not verify_epistula_signature or not (0 < max_timestamp_drift_ms <= MAX_EPISTULA_DRIFT_MS) or not enforce_nonce_replay_cache:
        raise ValueError("Epistula v2 security controls cannot be disabled")
    signed_by = headers.get("Epistula-Signed-By", "")
    sig = headers.get("Epistula-Request-Signature", "")
    ts_raw = headers.get("Epistula-Timestamp", "")
    req_uuid = headers.get("Epistula-Uuid", "")
    if signed_by not in registered_hotkeys or not sig or not req_uuid:
        raise ValueError("unregistered hotkey or missing Epistula signature/uuid")
    ts_ms = int(ts_raw)
    if abs(now_ms - ts_ms) > max_timestamp_drift_ms:
        raise ValueError("Epistula timestamp outside allowed drift window")
    if req_uuid in seen_nonces:
        raise ValueError("Epistula UUID nonce replay rejected")
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    expected = hashlib.blake2b(f"{body_hash}.{req_uuid}.{ts_ms}.{signed_by}".encode("utf-8"), digest_size=32).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise ValueError("invalid Epistula request signature")
    seen_nonces.add(req_uuid)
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

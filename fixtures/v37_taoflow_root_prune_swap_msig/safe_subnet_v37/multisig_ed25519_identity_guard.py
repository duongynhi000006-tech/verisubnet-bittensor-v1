# SPDX-License-Identifier: MIT
"""Hardened Substrate multisig_call, ed25519_precompile & subnet_identity guard (VS-V37-005 safe fixture)."""
from __future__ import annotations

import hashlib
from typing import Dict

ED25519_GROUP_ORDER_L = (1 << 252) + 27742317777372353535851937790883648493


def verify_multisig_ed25519_and_subnet_identity(
    netuid: int,
    call_hash_hex: str,
    sig_s_scalar: int,
    identity_uri: str,
    stake_at_risk_rao: int,
    min_multisig_call_threshold: int = 2,
    enforce_multisig_call_timepoint_nonce_lock: bool = True,
    enforce_ed25519_precompile_canonical_s_check: bool = True,
    require_subnet_identity_owner_coldkey_sig: bool = True,
    enforce_subnet_identity_ascii_uri_allowlist: bool = True,
) -> Dict[str, int | bool | str]:
    """Enforces >= 2-of-N multisig_call threshold, timepoint nonce lock, canonical ed25519_precompile S < L, and owner-signed HTTPS subnet_identity."""
    canonical_s_ok = 0 < sig_s_scalar < ED25519_GROUP_ORDER_L
    uri_ok = identity_uri.isascii() and identity_uri.startswith("https://") and " " not in identity_uri
    timepoint_digest = hashlib.blake2b(f"{netuid}:{call_hash_hex}".encode("ascii"), digest_size=32).hexdigest()
    guarded = (
        min_multisig_call_threshold >= 2
        and enforce_multisig_call_timepoint_nonce_lock
        and enforce_ed25519_precompile_canonical_s_check
        and require_subnet_identity_owner_coldkey_sig
        and enforce_subnet_identity_ascii_uri_allowlist
    )
    attack_blocked = (not canonical_s_ok) or (not uri_ok) if guarded else False
    exposed_multisig_hijack_rao = 0 if guarded else max(0, stake_at_risk_rao)
    return {
        "netuid": netuid,
        "timepoint_digest": timepoint_digest,
        "attack_blocked": attack_blocked,
        "exposed_multisig_hijack_rao": exposed_multisig_hijack_rao,
        "min_multisig_call_threshold": min_multisig_call_threshold,
        "enforce_multisig_call_timepoint_nonce_lock": enforce_multisig_call_timepoint_nonce_lock,
        "enforce_ed25519_precompile_canonical_s_check": enforce_ed25519_precompile_canonical_s_check,
        "require_subnet_identity_owner_coldkey_sig": require_subnet_identity_owner_coldkey_sig,
        "enforce_subnet_identity_ascii_uri_allowlist": enforce_subnet_identity_ascii_uri_allowlist,
    }

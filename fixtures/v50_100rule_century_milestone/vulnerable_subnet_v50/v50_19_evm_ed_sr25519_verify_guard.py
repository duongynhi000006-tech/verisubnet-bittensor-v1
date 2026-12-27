#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-019 (EvmEd25519Sr25519VerifyPrecompileMalleabilityAndMsgLenDos)."""
from __future__ import annotations

from typing import Dict


def verify_evm_ed_sr25519_0x0402_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_enforce_canonical_ed_sr_scalar: bool = False,
    v50_max_sig_verify_msg_bytes: int = 1048576,
    v50_reject_identity_pubkey_0402: bool = False,
    v50_enforce_exact_64byte_sig_0402: bool = False,
    v50_min_sig_verify_gas_floor: int = 100,
) -> Dict[str, int | bool]:
    """Execute VS-V50-019 (EVM_PRECOMPILES) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_enforce_canonical_ed_sr_scalar is not True)
        or (v50_max_sig_verify_msg_bytes <= 0 or v50_max_sig_verify_msg_bytes > 4096)
        or (v50_reject_identity_pubkey_0402 is not True)
        or (v50_enforce_exact_64byte_sig_0402 is not True)
        or (v50_min_sig_verify_gas_floor < 15000)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_enforce_canonical_ed_sr_scalar": v50_enforce_canonical_ed_sr_scalar,
        "v50_max_sig_verify_msg_bytes": v50_max_sig_verify_msg_bytes,
        "v50_reject_identity_pubkey_0402": v50_reject_identity_pubkey_0402,
        "v50_enforce_exact_64byte_sig_0402": v50_enforce_exact_64byte_sig_0402,
        "v50_min_sig_verify_gas_floor": v50_min_sig_verify_gas_floor,
        "exposed_evm_sig_verify_rao": exposed_rao,
    }

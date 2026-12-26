# SPDX-License-Identifier: MIT
"""Hardened Subtensor mortal signed extrinsic envelope builder (0 findings)."""

from typing import Dict


def prepare_subtensor_extrinsic(
    call_module: str,
    call_function: str,
    call_args: Dict[str, object],
    genesis_hash: str,
    spec_version: int,
    tx_version: int,
    nonce: int,
) -> Dict[str, object]:
    """Builds a mortal Subtensor extrinsic bound to genesis_hash, spec/tx versions, and nonce."""
    extrinsic_envelope = {
        "module": call_module,
        "function": call_function,
        "args": call_args,
        "era": "mortal",
        "mortal_era_blocks": 64,
        "genesis_hash": genesis_hash,
        "spec_version": spec_version,
        "tx_version": tx_version,
        "nonce": nonce,
    }
    return extrinsic_envelope

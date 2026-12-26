# SPDX-License-Identifier: MIT
"""Vulnerable Subtensor signed extrinsic envelope builder (fixture for VS-EXT-001)."""

from typing import Dict


def prepare_subtensor_extrinsic(
    call_module: str,
    call_function: str,
    call_args: Dict[str, object],
) -> Dict[str, object]:
    """Builds an immortal Subtensor extrinsic without genesis_hash, spec_version, or nonce."""
    extrinsic_envelope = {"module": call_module, "function": call_function, "args": call_args, "era": "immortal"}
    return extrinsic_envelope

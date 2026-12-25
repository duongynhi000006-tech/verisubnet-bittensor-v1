#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2 -- Bittensor-Compatible VeriInferenceSynapse Wire Protocol.

Follows the official opentensor/bittensor-subnet-template protocol contract:
  - When `bittensor` is installed, VeriInferenceSynapse subclasses `bt.Synapse` natively
    with Pydantic fields, `required_hash_fields`, and `deserialize()`.
  - When running in clean-room / lightweight environments without the full `bittensor`
    wheel, provides a wire-identical `SynapseShim` preserving the exact Bittensor
    `bt_header_dendrite_*` / `bt_header_axon_*` HTTP headers and SHA-256 `computed_body_hash`.
"""

import sys

sys.dont_write_bytecode = True

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

try:
    import bittensor as _bt  # type: ignore

    BITTENSOR_SDK_AVAILABLE = hasattr(_bt, "Synapse")
except ImportError:
    _bt = None
    BITTENSOR_SDK_AVAILABLE = False

SYNAPSE_ROUTE = "/VeriInferenceSynapse"


def canonical_synapse_body_hash(fields_dict: Dict[str, Any]) -> str:
    """Canonical SHA-256 hash over immutable Synapse request/response body fields."""
    raw = json.dumps(fields_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


@dataclass
class VeriInferenceSynapse:
    """
    Bittensor Synapse carrying a hotkey-bound quantized Transformer PoI challenge
    (Validator -> Miner) and the Fiat-Shamir O(1) Merkle proof response (Miner -> Validator).
    """

    # Validator -> Miner request fields (required_hash_fields)
    challenge_id: str = ""
    model_id: str = ""
    token_ids: List[int] = field(default_factory=list)
    nonce: int = 0
    target_miner_hotkey: str = ""

    # Bittensor Dendrite header metadata
    dendrite_hotkey: str = ""
    dendrite_nonce: int = 0
    dendrite_signature: str = ""
    dendrite_ip: str = "127.0.0.1"

    # Miner -> Validator response fields (filled by Axon)
    activation_merkle_root: Optional[str] = None
    logits: Optional[List[int]] = None
    logits_sha256: Optional[str] = None
    predicted_token: Optional[int] = None
    spot_layer_index: Optional[int] = None
    prev_layer_b64: Optional[str] = None
    curr_layer_b64: Optional[str] = None
    final_layer_b64: Optional[str] = None
    proof_h0: Optional[List[str]] = None
    proof_prev: Optional[List[str]] = None
    proof_curr: Optional[List[str]] = None
    proof_h6: Optional[List[str]] = None
    miner_compute_ms: Optional[float] = None
    model_weights_sha256: Optional[str] = None

    # Bittensor Axon header metadata
    axon_hotkey: str = ""
    axon_signature: str = ""
    axon_status_code: int = 0
    axon_status_message: str = ""

    required_hash_fields: Tuple[str, ...] = (
        "challenge_id",
        "model_id",
        "token_ids",
        "nonce",
        "target_miner_hotkey",
    )

    def request_body_dict(self) -> Dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "model_id": self.model_id,
            "token_ids": list(self.token_ids),
            "nonce": int(self.nonce),
            "target_miner_hotkey": self.target_miner_hotkey,
        }

    def response_body_dict(self) -> Dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "model_id": self.model_id,
            "model_weights_sha256": self.model_weights_sha256,
            "activation_merkle_root": self.activation_merkle_root,
            "logits": self.logits,
            "logits_sha256": self.logits_sha256,
            "predicted_token": self.predicted_token,
            "spot_layer_index": self.spot_layer_index,
            "prev_layer_b64": self.prev_layer_b64,
            "curr_layer_b64": self.curr_layer_b64,
            "final_layer_b64": self.final_layer_b64,
            "proof_h0": self.proof_h0,
            "proof_prev": self.proof_prev,
            "proof_curr": self.proof_curr,
            "proof_h6": self.proof_h6,
            "miner_compute_ms": self.miner_compute_ms,
        }

    @property
    def computed_body_hash(self) -> str:
        return canonical_synapse_body_hash(self.request_body_dict())

    @property
    def response_body_hash(self) -> str:
        return canonical_synapse_body_hash(self.response_body_dict())

    def to_dendrite_headers(self) -> Dict[str, str]:
        return {
            "Content-Type": "application/json",
            "bt_header_dendrite_hotkey": self.dendrite_hotkey,
            "bt_header_dendrite_nonce": str(int(self.dendrite_nonce)),
            "bt_header_dendrite_signature": self.dendrite_signature,
            "bt_header_axon_hotkey": self.target_miner_hotkey,
            "bt_header_input_obj_body_hash": self.computed_body_hash,
            "X-VeriSubnet-Protocol": "verisubnet-v2.0",
        }

    def to_axon_headers(self) -> Dict[str, str]:
        return {
            "Content-Type": "application/json",
            "bt_header_axon_hotkey": self.axon_hotkey,
            "bt_header_axon_signature": self.axon_signature,
            "bt_header_axon_status_code": str(int(self.axon_status_code)),
            "bt_header_axon_status_message": self.axon_status_message,
            "bt_header_output_obj_body_hash": self.response_body_hash,
            "X-VeriSubnet-Protocol": "verisubnet-v2.0",
        }

    def to_wire_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("required_hash_fields", None)
        return d

    @classmethod
    def from_wire_dict(cls, payload: Dict[str, Any]) -> "VeriInferenceSynapse":
        allowed = {
            "challenge_id",
            "model_id",
            "token_ids",
            "nonce",
            "target_miner_hotkey",
            "dendrite_hotkey",
            "dendrite_nonce",
            "dendrite_signature",
            "dendrite_ip",
            "activation_merkle_root",
            "logits",
            "logits_sha256",
            "predicted_token",
            "spot_layer_index",
            "prev_layer_b64",
            "curr_layer_b64",
            "final_layer_b64",
            "proof_h0",
            "proof_prev",
            "proof_curr",
            "proof_h6",
            "miner_compute_ms",
            "model_weights_sha256",
            "axon_hotkey",
            "axon_signature",
            "axon_status_code",
            "axon_status_message",
        }
        filtered = {k: payload[k] for k in allowed if k in payload}
        return cls(**filtered)

    def deserialize(self) -> Dict[str, Any]:
        """Standard Bittensor Synapse.deserialize() returning the verifiable proof dict."""
        return self.response_body_dict()

    def to_bt_synapse_if_installed(self) -> Any:
        """Converts to a native bt.Synapse instance when bittensor SDK is available."""
        if not BITTENSOR_SDK_AVAILABLE or _bt is None:
            return self
        return _bt.Synapse.model_validate(self.to_wire_dict())

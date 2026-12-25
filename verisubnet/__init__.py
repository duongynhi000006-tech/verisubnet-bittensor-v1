#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2: Bittensor Verifiable Neural Inference & Anti-Collusion Subnet.

Follows the official opentensor/bittensor-subnet-template structure:
  - verisubnet/protocol.py       : VeriInferenceSynapse (bt.Synapse compatible)
  - verisubnet/neural_poi.py     : Quantized 6-layer Transformer PoI + hotkey-bound perturbations + O(1) spot-check
  - verisubnet/crypto.py         : Ed25519 neuron signing, SS58 hotkeys, fail-closed path guards
  - verisubnet/merkle_log.py     : RFC-6962 domain-separated Merkle trees & consistency proofs
  - verisubnet/yuma_consensus.py : CRv3 Commit-Reveal Weights v3 + Fixed-Point Yuma (kappa=0.50, 0-rao conservation)
  - verisubnet/subtensor_rpc.py  : Live Bittensor Testnet/Finney Substrate HTTPS JSON-RPC client
  - neurons/miner.py             : Real HTTP/TCP Axon neuron server
  - neurons/validator.py         : Real HTTP/TCP Dendrite validator & Subtensor weight setter
"""

import sys

sys.dont_write_bytecode = True

__version__ = "2.0.0"
__protocol_version__ = "verisubnet-v2.0"

__all__ = [
    "__version__",
    "__protocol_version__",
]

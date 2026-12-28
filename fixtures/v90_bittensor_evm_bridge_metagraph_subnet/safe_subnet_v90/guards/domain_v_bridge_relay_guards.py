#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 6-bit provenance guards for Domain V (Cross-Chain Alpha/TAO Bridge Relay)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
BRIDGE_QUORUM_MIN_BPS = 6_667
BRIDGE_MAX_RELAYER_FEE_BPS = 100
BRIDGE_MAX_ORACLE_AGE_BLOCKS = 30


def verify_bridge_quorum_guard(bridge_domain: str, quorum_bps: int, distinct_signers: int) -> bool:
    if not bridge_domain or not (quorum_bps >= BRIDGE_QUORUM_MIN_BPS) or not (distinct_signers >= 3):
        raise ValueError("bridge guardian quorum below supermajority")
    return True


def verify_bridge_nullifier_guard(src_chain_id: int, dst_chain_id: int, message_nonce: int, amount_rao: int) -> bool:
    if not (src_chain_id != dst_chain_id) or message_nonce <= 0 or not (amount_rao > 0):
        raise ValueError("invalid bridge nullifier route")
    return True


def verify_bridge_escrow_guard(netuid: int, mint_amount_rao: int, locked_escrow_rao: int) -> int:
    if netuid < 0 or not (mint_amount_rao > 0) or not (mint_amount_rao <= locked_escrow_rao):
        raise ValueError("bridge mint exceeds locked escrow")
    return mint_amount_rao


def verify_bridge_breaker_guard(netuid: int, window_outflow_rao: int, max_window_outflow_rao: int, oracle_age_blocks: int) -> bool:
    if netuid < 0 or max_window_outflow_rao <= 0 or not (window_outflow_rao <= max_window_outflow_rao):
        raise ValueError("bridge outflow exceeds circuit breaker")
    if not (oracle_age_blocks <= BRIDGE_MAX_ORACLE_AGE_BLOCKS):
        raise ValueError("stale bridge oracle")
    return True


def verify_bridge_relayer_guard(recipient_ss58: str, payload_digest: str, relayer_fee_bps: int) -> int:
    if not recipient_ss58 or not payload_digest or not (0 <= relayer_fee_bps <= BRIDGE_MAX_RELAYER_FEE_BPS):
        raise ValueError("bridge relayer payout invalid")
    return relayer_fee_bps

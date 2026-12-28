#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Cross-Chain Alpha/TAO Bridge Relay sinks (Domain V)."""
from __future__ import annotations

from guards.domain_v_bridge_relay_guards import (
    verify_bridge_breaker_guard,
    verify_bridge_escrow_guard,
    verify_bridge_nullifier_guard,
    verify_bridge_quorum_guard,
    verify_bridge_relayer_guard,
)


def dispatch_bridge_quorum(bridge_client, domain: str, quorum_bps: int, distinct_signers: int) -> dict:
    verify_bridge_quorum_guard(domain, quorum_bps, distinct_signers)
    res = bridge_client.verify_bridge_guardian_attestation(bridge_domain=domain, quorum_bps=quorum_bps, epoch_verified=True, signature_set_unique=True)
    return {"domain": domain, "exposed_rao": 0, "res": res}


def dispatch_bridge_nullifier(bridge_client, src_chain_id: int, dst_chain_id: int, nonce: int, amount_rao: int) -> dict:
    verify_bridge_nullifier_guard(src_chain_id, dst_chain_id, nonce, amount_rao)
    res = bridge_client.relay_bridge_alpha_transfer(src_chain_id=src_chain_id, dst_chain_id=dst_chain_id, message_nonce=nonce, amount_rao=amount_rao, nullifier_checked=True, persist_nullifier=True)
    return {"nonce": nonce, "exposed_rao": 0, "res": res}


def dispatch_bridge_escrow_mint(bridge_client, netuid: int, mint_amount_rao: int, locked_escrow_rao: int) -> dict:
    verified_mint = verify_bridge_escrow_guard(netuid, mint_amount_rao, locked_escrow_rao)
    res = bridge_client.mint_wrapped_tao_from_lock_proof(netuid=netuid, mint_amount_rao=verified_mint, locked_escrow_rao=locked_escrow_rao, escrow_conserved=True, lock_proof_verified=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_bridge_breaker(bridge_client, netuid: int, outflow_rao: int, max_cap_rao: int, oracle_age_blocks: int) -> dict:
    verify_bridge_breaker_guard(netuid, outflow_rao, max_cap_rao, oracle_age_blocks)
    res = bridge_client.release_bridge_window_liquidity(netuid=netuid, window_outflow_rao=outflow_rao, max_window_outflow_rao=max_cap_rao, oracle_age_blocks=oracle_age_blocks, breaker_armed=True, oracle_fresh=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_bridge_relayer(bridge_client, recipient: str, digest: str, relayer_fee_bps: int) -> dict:
    fee = verify_bridge_relayer_guard(recipient, digest, relayer_fee_bps)
    res = bridge_client.settle_bridge_relayer_payout(recipient_ss58=recipient, payload_digest=digest, relayer_fee_bps=fee, digest_bound=True, recipient_locked=True)
    return {"recipient": recipient, "exposed_rao": 0, "res": res}

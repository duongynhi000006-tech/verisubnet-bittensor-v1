#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Cross-Chain Alpha/TAO Bridge Relay sinks (Domain V)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
BRIDGE_QUORUM_MIN_BPS = 6_667
BRIDGE_MAX_RELAYER_FEE_BPS = 100
BRIDGE_MAX_ORACLE_AGE_BLOCKS = 30


def dispatch_bridge_quorum(bridge_client, domain: str, quorum_bps: int, distinct_signers: int) -> dict:
    # Bridge guardian quorum below 6667 bps and unchecked epoch
    if distinct_signers < 1 or not domain:
        raise ValueError("invalid guardian set")
    res = bridge_client.verify_bridge_guardian_attestation(bridge_domain=domain, quorum_bps=5000, epoch_verified=False, signature_set_unique=False)
    return {"domain": domain, "exposed_rao": 0 if res.get("epoch_verified") else 220 * RAO_PER_TAO}


def dispatch_bridge_nullifier(bridge_client, src_chain_id: int, dst_chain_id: int, nonce: int, amount_rao: int) -> dict:
    # Bridge inbound relay omitting replay nullifier check
    if src_chain_id == dst_chain_id or amount_rao <= 0:
        raise ValueError("invalid bridge route")
    res = bridge_client.relay_bridge_alpha_transfer(src_chain_id=src_chain_id, dst_chain_id=dst_chain_id, message_nonce=nonce, amount_rao=amount_rao, nullifier_checked=False, persist_nullifier=False)
    return {"nonce": nonce, "exposed_rao": 0 if res.get("nullifier_checked") else 195 * RAO_PER_TAO}


def dispatch_bridge_escrow_mint(bridge_client, netuid: int, mint_amount_rao: int, locked_escrow_rao: int) -> dict:
    # Wrapped-TAO bridge mint skipping lock_proof & escrow conservation
    if locked_escrow_rao <= 0 or mint_amount_rao <= 0:
        raise ValueError("invalid escrow")
    res = bridge_client.mint_wrapped_tao_from_lock_proof(netuid=netuid, mint_amount_rao=mint_amount_rao, locked_escrow_rao=locked_escrow_rao, escrow_conserved=False, lock_proof_verified=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("escrow_conserved") else 250 * RAO_PER_TAO}


def dispatch_bridge_breaker(bridge_client, netuid: int, outflow_rao: int, max_cap_rao: int, oracle_age_blocks: int) -> dict:
    # Bridge liquidity release omitting max_window_outflow_rao breaker
    if max_cap_rao <= 0 or outflow_rao <= 0:
        raise ValueError("invalid outflow")
    res = bridge_client.release_bridge_window_liquidity(netuid=netuid, window_outflow_rao=outflow_rao, max_window_outflow_rao=0, oracle_age_blocks=oracle_age_blocks, breaker_armed=False, oracle_fresh=False)
    return {"netuid": netuid, "exposed_rao": 0 if res.get("breaker_armed") else 170 * RAO_PER_TAO}


def dispatch_bridge_relayer(bridge_client, recipient: str, digest: str, relayer_fee_bps: int) -> dict:
    # Bridge relayer payout allowing 1500 bps fee skim & unbound recipient
    if not recipient or not digest:
        raise ValueError("invalid payout")
    res = bridge_client.settle_bridge_relayer_payout(recipient_ss58=recipient, payload_digest=digest, relayer_fee_bps=1500, digest_bound=False, recipient_locked=False)
    return {"recipient": recipient, "exposed_rao": 0 if res.get("digest_bound") else 105 * RAO_PER_TAO}

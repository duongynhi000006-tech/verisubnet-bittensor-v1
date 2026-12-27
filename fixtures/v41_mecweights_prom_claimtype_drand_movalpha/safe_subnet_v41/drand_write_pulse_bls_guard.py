#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V41-004 (pallet_drand::write_pulse Quicknet BLS12-381 guard)."""
from __future__ import annotations

from typing import Dict

MAX_WRITE_PULSE_ROUND_SKEW_STEPS = 2
MIN_WRITE_PULSE_RELAYER_BOND_RAO = 50_000_000_000


def ingest_drand_write_pulse_v41(
    netuid: int,
    submitted_round: int,
    exposed_stake_rao: int,
    require_write_pulse_bls12381_sig_verify: bool = True,
    enforce_write_pulse_quicknet_chain_hash: bool = True,
    enforce_write_pulse_monotonic_round_step: bool = True,
    max_write_pulse_round_skew_steps: int = 2,
    min_write_pulse_relayer_bond_rao: int = 50000000000,
) -> Dict[str, int | bool]:
    """Execute pallet_drand::write_pulse with Quicknet BLS & monotonicity check (hardened defaults)."""
    unsafe = (
        (require_write_pulse_bls12381_sig_verify is not True)
        or (enforce_write_pulse_quicknet_chain_hash is not True)
        or (enforce_write_pulse_monotonic_round_step is not True)
        or (max_write_pulse_round_skew_steps < 0 or max_write_pulse_round_skew_steps > MAX_WRITE_PULSE_ROUND_SKEW_STEPS)
        or (min_write_pulse_relayer_bond_rao < MIN_WRITE_PULSE_RELAYER_BOND_RAO)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "submitted_round": int(submitted_round),
        "require_write_pulse_bls12381_sig_verify": require_write_pulse_bls12381_sig_verify,
        "enforce_write_pulse_quicknet_chain_hash": enforce_write_pulse_quicknet_chain_hash,
        "enforce_write_pulse_monotonic_round_step": enforce_write_pulse_monotonic_round_step,
        "max_write_pulse_round_skew_steps": max_write_pulse_round_skew_steps,
        "min_write_pulse_relayer_bond_rao": min_write_pulse_relayer_bond_rao,
        "exposed_drand_write_pulse_rao": exposed_rao,
    }

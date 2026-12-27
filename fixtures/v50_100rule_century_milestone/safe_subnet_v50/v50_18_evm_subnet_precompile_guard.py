#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor subnet fixture: VS-V50-018 (EvmSubnetPrecompileUnauthorizedHyperparamAndDelegatecallOrigin)."""
from __future__ import annotations

from typing import Dict


def dispatch_evm_subnet_0x0803_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_enforce_subnet_0803_owner_h160: bool = True,
    v50_reject_delegatecall_subnet_0803: bool = True,
    v50_min_evm_hyperparam_cooldown_blk: int = 360,
    v50_enforce_subnet_0803_chain_964: bool = True,
    v50_enforce_subnet_0803_param_clamp: bool = True,
) -> Dict[str, int | bool]:
    """Execute VS-V50-018 (EVM_PRECOMPILES) invariant guard (hardened defaults)."""
    unsafe = (
        (v50_enforce_subnet_0803_owner_h160 is not True)
        or (v50_reject_delegatecall_subnet_0803 is not True)
        or (v50_min_evm_hyperparam_cooldown_blk < 360)
        or (v50_enforce_subnet_0803_chain_964 is not True)
        or (v50_enforce_subnet_0803_param_clamp is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_enforce_subnet_0803_owner_h160": v50_enforce_subnet_0803_owner_h160,
        "v50_reject_delegatecall_subnet_0803": v50_reject_delegatecall_subnet_0803,
        "v50_min_evm_hyperparam_cooldown_blk": v50_min_evm_hyperparam_cooldown_blk,
        "v50_enforce_subnet_0803_chain_964": v50_enforce_subnet_0803_chain_964,
        "v50_enforce_subnet_0803_param_clamp": v50_enforce_subnet_0803_param_clamp,
        "exposed_evm_subnet_precompile_rao": exposed_rao,
    }

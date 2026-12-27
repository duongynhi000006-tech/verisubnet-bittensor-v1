#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-015 (EvmStakingPrecompileV2CallerSpoofGasGriefAndWeiDustLoss)."""
from __future__ import annotations

from typing import Dict


def dispatch_evm_staking_v2_0x0805_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_enforce_staking_v2_h160_binding: bool = False,
    v50_reject_delegatecall_staking_v2: bool = False,
    v50_min_staking_v2_gas_stipend: int = 2300,
    v50_enforce_wei_1e9_rao_exact: bool = False,
    v50_max_staking_v2_slippage_bps: int = 5000,
) -> Dict[str, int | bool]:
    """Execute VS-V50-015 (EVM_PRECOMPILES) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_enforce_staking_v2_h160_binding is not True)
        or (v50_reject_delegatecall_staking_v2 is not True)
        or (v50_min_staking_v2_gas_stipend < 50000)
        or (v50_enforce_wei_1e9_rao_exact is not True)
        or (v50_max_staking_v2_slippage_bps <= 0 or v50_max_staking_v2_slippage_bps > 200)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_enforce_staking_v2_h160_binding": v50_enforce_staking_v2_h160_binding,
        "v50_reject_delegatecall_staking_v2": v50_reject_delegatecall_staking_v2,
        "v50_min_staking_v2_gas_stipend": v50_min_staking_v2_gas_stipend,
        "v50_enforce_wei_1e9_rao_exact": v50_enforce_wei_1e9_rao_exact,
        "v50_max_staking_v2_slippage_bps": v50_max_staking_v2_slippage_bps,
        "exposed_evm_staking_v2_rao": exposed_rao,
    }

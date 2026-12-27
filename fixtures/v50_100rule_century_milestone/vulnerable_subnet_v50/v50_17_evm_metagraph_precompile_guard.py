#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-017 (EvmMetagraphPrecompileUnboundedReadAmplificationAndStaleOracle)."""
from __future__ import annotations

from typing import Dict


def query_evm_metagraph_0x0802_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_max_metagraph_page_uids: int = 4096,
    v50_max_metagraph_block_lag: int = 500,
    v50_enforce_metagraph_gas_meter: bool = False,
    v50_reject_unregistered_netuid_0802: bool = False,
    v50_enforce_0802_ema_price_oracle: bool = False,
) -> Dict[str, int | bool]:
    """Execute VS-V50-017 (EVM_PRECOMPILES) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_max_metagraph_page_uids <= 0 or v50_max_metagraph_page_uids > 64)
        or (v50_max_metagraph_block_lag <= 0 or v50_max_metagraph_block_lag > 10)
        or (v50_enforce_metagraph_gas_meter is not True)
        or (v50_reject_unregistered_netuid_0802 is not True)
        or (v50_enforce_0802_ema_price_oracle is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_max_metagraph_page_uids": v50_max_metagraph_page_uids,
        "v50_max_metagraph_block_lag": v50_max_metagraph_block_lag,
        "v50_enforce_metagraph_gas_meter": v50_enforce_metagraph_gas_meter,
        "v50_reject_unregistered_netuid_0802": v50_reject_unregistered_netuid_0802,
        "v50_enforce_0802_ema_price_oracle": v50_enforce_0802_ema_price_oracle,
        "exposed_evm_metagraph_rao": exposed_rao,
    }

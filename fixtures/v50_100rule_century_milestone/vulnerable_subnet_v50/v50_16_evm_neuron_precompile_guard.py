#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor subnet fixture: VS-V50-016 (EvmNeuronPrecompileWeightArrayDosVersionKeyAndStaticcallGuard)."""
from __future__ import annotations

from typing import Dict


def dispatch_evm_neuron_0x0804_v50(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v50_max_neuron_precompile_uids_len: int = 16384,
    v50_enforce_neuron_0804_ver_key: bool = False,
    v50_reject_staticcall_state_write: bool = False,
    v50_enforce_neuron_0804_hotkey_sig: bool = False,
    v50_min_neuron_0804_gas_per_uid: int = 10,
) -> Dict[str, int | bool]:
    """Execute VS-V50-016 (EVM_PRECOMPILES) invariant guard (vulnerable defaults)."""
    unsafe = (
        (v50_max_neuron_precompile_uids_len <= 0 or v50_max_neuron_precompile_uids_len > 256)
        or (v50_enforce_neuron_0804_ver_key is not True)
        or (v50_reject_staticcall_state_write is not True)
        or (v50_enforce_neuron_0804_hotkey_sig is not True)
        or (v50_min_neuron_0804_gas_per_uid < 2500)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v50_max_neuron_precompile_uids_len": v50_max_neuron_precompile_uids_len,
        "v50_enforce_neuron_0804_ver_key": v50_enforce_neuron_0804_ver_key,
        "v50_reject_staticcall_state_write": v50_reject_staticcall_state_write,
        "v50_enforce_neuron_0804_hotkey_sig": v50_enforce_neuron_0804_hotkey_sig,
        "v50_min_neuron_0804_gas_per_uid": v50_min_neuron_0804_gas_per_uid,
        "exposed_evm_neuron_precompile_rao": exposed_rao,
    }

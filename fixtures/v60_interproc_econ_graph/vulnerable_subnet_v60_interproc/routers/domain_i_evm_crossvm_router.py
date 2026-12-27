#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Cross-Pallet/Cross-VM Routers (SUBTENSOR_EVM_CROSSVM_GRAPH)."""
from __future__ import annotations

from typing import Dict

from sinks.domain_i_evm_crossvm_sinks import sink_evm_assoc_to_staking_v2_v60, sink_metagraph_oracle_to_withdraw_v60, sink_subnet_to_neuron_precompile_v60, sink_edsr25519_to_withdraw_v60, sink_precompile_multicall_dos_v60


def route_evm_assoc_to_staking_v2_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-016 (pallet_subtensor::associate_evm_key -> evm_precompile_0x0805::staking_v2 -> pallet_subtensor::stake_ledger)."""
    return sink_evm_assoc_to_staking_v2_v60(netuid, block_number, exposed_stake_rao)

def route_metagraph_oracle_to_withdraw_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-017 (evm_precompile_0x0802::metagraph -> evm_precompile_0x0805::staking_v2 -> pallet_evm::withdraw)."""
    return sink_metagraph_oracle_to_withdraw_v60(netuid, block_number, exposed_stake_rao)

def route_subnet_to_neuron_precompile_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-018 (evm_precompile_0x0803::subnet -> evm_precompile_0x0804::neuron -> pallet_subtensor::hyperparams)."""
    return sink_subnet_to_neuron_precompile_v60(netuid, block_number, exposed_stake_rao)

def route_edsr25519_to_withdraw_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-019 (evm_precompile_0x0402_0x0403::ed_sr25519 -> pallet_evm::eip155_replay_guard -> pallet_evm::withdraw)."""
    return sink_edsr25519_to_withdraw_v60(netuid, block_number, exposed_stake_rao)

def route_precompile_multicall_dos_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-020 (evm_precompile_0x0802::metagraph -> evm_precompile_0x0804::neuron -> evm_precompile_0x0805::staking_v2)."""
    return sink_precompile_multicall_dos_v60(netuid, block_number, exposed_stake_rao)

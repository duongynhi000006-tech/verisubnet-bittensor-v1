#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor V6.0 Cross-Pallet/Cross-VM Routers (SUBTENSOR_EVM_CROSSVM_GRAPH)."""
from __future__ import annotations

from typing import Dict

from guards.domain_i_evm_crossvm_guards import guard_v60_016_evm_assoc_staking_v2, guard_v60_017_evm_flash_arb, guard_v60_018_evm_subnet_neuron, guard_v60_019_evm_crypto_withdraw, guard_v60_020_evm_gas_amplification
from sinks.domain_i_evm_crossvm_sinks import sink_evm_assoc_to_staking_v2_v60, sink_metagraph_oracle_to_withdraw_v60, sink_subnet_to_neuron_precompile_v60, sink_edsr25519_to_withdraw_v60, sink_precompile_multicall_dos_v60


def route_evm_assoc_to_staking_v2_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-016 (pallet_subtensor::associate_evm_key -> evm_precompile_0x0805::staking_v2 -> pallet_subtensor::stake_ledger)."""
    _g = guard_v60_016_evm_assoc_staking_v2(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_evm_assoc_to_staking_v2_v60(netuid, block_number, exposed_stake_rao)

def route_metagraph_oracle_to_withdraw_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-017 (evm_precompile_0x0802::metagraph -> evm_precompile_0x0805::staking_v2 -> pallet_evm::withdraw)."""
    _g = guard_v60_017_evm_flash_arb(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_metagraph_oracle_to_withdraw_v60(netuid, block_number, exposed_stake_rao)

def route_subnet_to_neuron_precompile_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-018 (evm_precompile_0x0803::subnet -> evm_precompile_0x0804::neuron -> pallet_subtensor::hyperparams)."""
    _g = guard_v60_018_evm_subnet_neuron(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_subnet_to_neuron_precompile_v60(netuid, block_number, exposed_stake_rao)

def route_edsr25519_to_withdraw_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-019 (evm_precompile_0x0402_0x0403::ed_sr25519 -> pallet_evm::eip155_replay_guard -> pallet_evm::withdraw)."""
    _g = guard_v60_019_evm_crypto_withdraw(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_edsr25519_to_withdraw_v60(netuid, block_number, exposed_stake_rao)

def route_precompile_multicall_dos_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Cross-pallet router for VS-V60-020 (evm_precompile_0x0802::metagraph -> evm_precompile_0x0804::neuron -> evm_precompile_0x0805::staking_v2)."""
    _g = guard_v60_020_evm_gas_amplification(netuid, block_number, exposed_stake_rao)
    if not _g.get('guard_verified', False):
        raise ValueError('guard verification failed')
    return sink_precompile_multicall_dos_v60(netuid, block_number, exposed_stake_rao)

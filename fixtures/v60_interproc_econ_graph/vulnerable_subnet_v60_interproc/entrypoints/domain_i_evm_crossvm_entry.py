#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Entrypoints (SUBTENSOR_EVM_CROSSVM_GRAPH): calls routers/domain_i_evm_crossvm_router.py."""
from __future__ import annotations

from typing import Dict

from routers.domain_i_evm_crossvm_router import route_evm_assoc_to_staking_v2_v60, route_metagraph_oracle_to_withdraw_v60, route_subnet_to_neuron_precompile_v60, route_edsr25519_to_withdraw_v60, route_precompile_multicall_dos_v60


def entry_evm_assoc_staking_v2_spoof_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-016 (EvmAssociateKeyToStakingPrecompileV2SpoofChain)."""
    return route_evm_assoc_to_staking_v2_v60(netuid, block_number, exposed_stake_rao)

def entry_evm_metagraph_flash_arb_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-017 (EvmMetagraphOracleReadToStakingPrecompileFlashArbChain)."""
    return route_metagraph_oracle_to_withdraw_v60(netuid, block_number, exposed_stake_rao)

def entry_evm_subnet_neuron_takeover_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-018 (EvmSubnetPrecompileToNeuronPrecompileTakeoverChain)."""
    return route_subnet_to_neuron_precompile_v60(netuid, block_number, exposed_stake_rao)

def entry_evm_crypto_malleability_withdraw_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-019 (EvmEdSr25519VerifyMalleabilityToCrossVmWithdrawChain)."""
    return route_edsr25519_to_withdraw_v60(netuid, block_number, exposed_stake_rao)

def entry_evm_gas_stipend_amplification_v60(netuid: int, block_number: int, exposed_stake_rao: int) -> Dict[str, int | bool]:
    """Entry extrinsic for VS-V60-020 (EvmPrecompileBatchGasStipendToMetagraphAmplificationChain)."""
    return route_precompile_multicall_dos_v60(netuid, block_number, exposed_stake_rao)

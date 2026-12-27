#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor V6.0 Cross-Pallet/Cross-VM Sinks (SUBTENSOR_EVM_CROSSVM_GRAPH)."""
from __future__ import annotations

from typing import Dict


def sink_evm_assoc_to_staking_v2_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_016_enforce_canonical_blake2b_evm_map: bool = False,
    v60_016_reject_evm_delegatecall_context: bool = False,
    v60_016_subtensor_evm_chain_id: int = 1,
    v60_016_enforce_exact_1e9_wei_to_rao: bool = False,
    v60_016_require_eip712_assoc_signature: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-016 (EvmAssociateKeyToStakingPrecompileV2SpoofChain, vulnerable defaults)."""
    unsafe = (
        (v60_016_enforce_canonical_blake2b_evm_map is not True)
        or (v60_016_reject_evm_delegatecall_context is not True)
        or (v60_016_subtensor_evm_chain_id != 964)
        or (v60_016_enforce_exact_1e9_wei_to_rao is not True)
        or (v60_016_require_eip712_assoc_signature is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_016_enforce_canonical_blake2b_evm_map": v60_016_enforce_canonical_blake2b_evm_map,
        "v60_016_reject_evm_delegatecall_context": v60_016_reject_evm_delegatecall_context,
        "v60_016_subtensor_evm_chain_id": v60_016_subtensor_evm_chain_id,
        "v60_016_enforce_exact_1e9_wei_to_rao": v60_016_enforce_exact_1e9_wei_to_rao,
        "v60_016_require_eip712_assoc_signature": v60_016_require_eip712_assoc_signature,
        "exposed_v60_016_evm_assoc_spoof_rao": exposed_rao,
    }

def sink_metagraph_oracle_to_withdraw_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_017_require_ema_metagraph_oracle: bool = False,
    v60_017_enforce_cross_vm_reentrancy_lock: bool = False,
    v60_017_max_precompile_calls_per_tx: int = 64,
    v60_017_max_cross_vm_swap_slippage_bps: int = 3000,
    v60_017_verify_post_withdraw_k_invariant: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-017 (EvmMetagraphOracleReadToStakingPrecompileFlashArbChain, vulnerable defaults)."""
    unsafe = (
        (v60_017_require_ema_metagraph_oracle is not True)
        or (v60_017_enforce_cross_vm_reentrancy_lock is not True)
        or (v60_017_max_precompile_calls_per_tx <= 0 or v60_017_max_precompile_calls_per_tx > 8)
        or (v60_017_max_cross_vm_swap_slippage_bps <= 0 or v60_017_max_cross_vm_swap_slippage_bps > 150)
        or (v60_017_verify_post_withdraw_k_invariant is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_017_require_ema_metagraph_oracle": v60_017_require_ema_metagraph_oracle,
        "v60_017_enforce_cross_vm_reentrancy_lock": v60_017_enforce_cross_vm_reentrancy_lock,
        "v60_017_max_precompile_calls_per_tx": v60_017_max_precompile_calls_per_tx,
        "v60_017_max_cross_vm_swap_slippage_bps": v60_017_max_cross_vm_swap_slippage_bps,
        "v60_017_verify_post_withdraw_k_invariant": v60_017_verify_post_withdraw_k_invariant,
        "exposed_v60_017_evm_flash_arb_rao": exposed_rao,
    }

def sink_subnet_to_neuron_precompile_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_018_require_owner_h160_origin_proof: bool = False,
    v60_018_reject_staticcall_state_writes: bool = False,
    v60_018_min_hyperparam_timelock_blocks: int = 0,
    v60_018_max_neuron_weight_array_len: int = 4096,
    v60_018_require_mainnet_chain_id_964: int = 945,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-018 (EvmSubnetPrecompileToNeuronPrecompileTakeoverChain, vulnerable defaults)."""
    unsafe = (
        (v60_018_require_owner_h160_origin_proof is not True)
        or (v60_018_reject_staticcall_state_writes is not True)
        or (v60_018_min_hyperparam_timelock_blocks < 7200)
        or (v60_018_max_neuron_weight_array_len <= 0 or v60_018_max_neuron_weight_array_len > 256)
        or (v60_018_require_mainnet_chain_id_964 != 964)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_018_require_owner_h160_origin_proof": v60_018_require_owner_h160_origin_proof,
        "v60_018_reject_staticcall_state_writes": v60_018_reject_staticcall_state_writes,
        "v60_018_min_hyperparam_timelock_blocks": v60_018_min_hyperparam_timelock_blocks,
        "v60_018_max_neuron_weight_array_len": v60_018_max_neuron_weight_array_len,
        "v60_018_require_mainnet_chain_id_964": v60_018_require_mainnet_chain_id_964,
        "exposed_v60_018_evm_subnet_takeover_rao": exposed_rao,
    }

def sink_edsr25519_to_withdraw_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_019_enforce_canonical_scalar_lt_l: bool = False,
    v60_019_max_verify_message_bytes: int = 262144,
    v60_019_eip155_replay_chain_id: int = 0,
    v60_019_enforce_monotonic_withdraw_nonce: bool = False,
    v60_019_reject_non_1e9_wei_dust: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-019 (EvmEdSr25519VerifyMalleabilityToCrossVmWithdrawChain, vulnerable defaults)."""
    unsafe = (
        (v60_019_enforce_canonical_scalar_lt_l is not True)
        or (v60_019_max_verify_message_bytes <= 0 or v60_019_max_verify_message_bytes > 4096)
        or (v60_019_eip155_replay_chain_id != 964)
        or (v60_019_enforce_monotonic_withdraw_nonce is not True)
        or (v60_019_reject_non_1e9_wei_dust is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_019_enforce_canonical_scalar_lt_l": v60_019_enforce_canonical_scalar_lt_l,
        "v60_019_max_verify_message_bytes": v60_019_max_verify_message_bytes,
        "v60_019_eip155_replay_chain_id": v60_019_eip155_replay_chain_id,
        "v60_019_enforce_monotonic_withdraw_nonce": v60_019_enforce_monotonic_withdraw_nonce,
        "v60_019_reject_non_1e9_wei_dust": v60_019_reject_non_1e9_wei_dust,
        "exposed_v60_019_evm_crypto_withdraw_rao": exposed_rao,
    }

def sink_precompile_multicall_dos_v60(
    netuid: int,
    block_number: int,
    exposed_stake_rao: int,
    v60_020_max_forwarded_gas_stipend: int = 30000000,
    v60_020_max_metagraph_page_neurons: int = 4096,
    v60_020_max_cross_vm_call_depth: int = 64,
    v60_020_enforce_substrate_weight_gas_meter: bool = False,
    v60_020_require_oog_atomic_rollback: bool = False,
) -> Dict[str, int | bool]:
    """Sink for VS-V60-020 (EvmPrecompileBatchGasStipendToMetagraphAmplificationChain, vulnerable defaults)."""
    unsafe = (
        (v60_020_max_forwarded_gas_stipend <= 0 or v60_020_max_forwarded_gas_stipend > 2000000)
        or (v60_020_max_metagraph_page_neurons <= 0 or v60_020_max_metagraph_page_neurons > 256)
        or (v60_020_max_cross_vm_call_depth <= 0 or v60_020_max_cross_vm_call_depth > 8)
        or (v60_020_enforce_substrate_weight_gas_meter is not True)
        or (v60_020_require_oog_atomic_rollback is not True)
    )
    exposed_rao = (exposed_stake_rao * 3) // 10 if unsafe else 0
    return {
        "netuid": int(netuid),
        "block_number": int(block_number),
        "v60_020_max_forwarded_gas_stipend": v60_020_max_forwarded_gas_stipend,
        "v60_020_max_metagraph_page_neurons": v60_020_max_metagraph_page_neurons,
        "v60_020_max_cross_vm_call_depth": v60_020_max_cross_vm_call_depth,
        "v60_020_enforce_substrate_weight_gas_meter": v60_020_enforce_substrate_weight_gas_meter,
        "v60_020_require_oog_atomic_rollback": v60_020_require_oog_atomic_rollback,
        "exposed_v60_020_evm_gas_amp_rao": exposed_rao,
    }

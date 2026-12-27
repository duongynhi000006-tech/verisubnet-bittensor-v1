#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V6.0 -- Declarative Specification Registry for 25 Whole-Subnet Interprocedural
Cross-Extrinsic, Subtensor-EVM Cross-VM & Multi-Block Economic-Attack Graph Rules
(VS-V60-001 .. VS-V60-025: 100 -> 125 Rules Architectural Leap!).

Domains:
  F. Whole-Subnet Cross-Pallet Staking, Move/Transfer & Coldkey Lifecycle Chains (VS-V60-001 .. VS-V60-005)
  G. Interprocedural Childkey DAG, Yuma v2/v3 Consensus & Mechanism-Weight Chains (VS-V60-006 .. VS-V60-010)
  H. Multi-Block dTAO Constant-Product AMM, CLMM & Moving-Alpha Replay Chains (VS-V60-011 .. VS-V60-015)
  I. Subtensor Frontier EVM Precompile (0x0800..0x0805, 0x0402/0x0403) Cross-VM Chains (VS-V60-016 .. VS-V60-020)
  J. Subnet Governance, Immunity/Pruning, Crowdloan, Axon/Epistula & SafeMode Chains (VS-V60-021 .. VS-V60-025)

100% Pure Python 3.10+ standard library, zero third-party PyPI packages, zero socket/DNS,
zero ast.Assert, zero bare except, exact integer rao/bps/wei invariants.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Tuple

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
BPS_DENOMINATOR = 10_000


@dataclass(frozen=True)
class ParamSpec:
    name: str
    kind: str  # "bool_true" | "bool_false" | "int_min" | "int_max" | "int_range" | "int_eq"
    safe_val: Any
    vuln_val: Any
    reason_code: str
    min_val: int = 0
    max_val: int = 0


@dataclass(frozen=True)
class V60RuleSpec:
    rule_id: str
    suite_index: int
    suite_key: str
    domain: str
    name: str
    severity: str  # "CRITICAL" | "HIGH"
    security_severity: str
    cwe: str
    tags: Tuple[str, ...]
    short_desc: str
    full_desc: str
    pallets_crossed: Tuple[str, ...]
    cross_vm_boundary: bool
    entry_file: str
    entry_fn: str
    router_file: str
    router_fn: str
    guard_file: str
    guard_fn: str
    sink_file: str
    sink_fn: str
    exposure_field: str
    finney_reason: str
    finney_pred_id: str
    finney_desc: str
    sarif_line_base: int
    exposure_divisor: int
    params: Tuple[ParamSpec, ...]


def _strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def param_value_is_safe(spec: ParamSpec, val: Any) -> bool:
    if spec.kind == "bool_true":
        return val is True
    if spec.kind == "bool_false":
        return val is False
    if not _strict_int(val):
        return False
    if spec.kind == "int_min":
        return val >= spec.min_val
    if spec.kind == "int_max":
        return 0 < val <= spec.max_val
    if spec.kind == "int_range":
        return spec.min_val <= val <= spec.max_val
    if spec.kind == "int_eq":
        return val == spec.safe_val
    return False


def format_safe_rhs(spec: ParamSpec) -> str:
    if isinstance(spec.safe_val, bool):
        return "True" if spec.safe_val else "False"
    return str(int(spec.safe_val))


def _top1_bps(sub: Mapping[str, Any]) -> int:
    tv = sub.get("top_validators", [])
    return int(tv[0].get("stake_weight_share_bps", 0)) if tv else 0


def _top3_bps(sub: Mapping[str, Any]) -> int:
    tv = sub.get("top_validators", [])
    return sum(int(x.get("stake_weight_share_bps", 0)) for x in tv[:3])


def evaluate_finney_predicate(
    pred_id: str,
    sub: Mapping[str, Any],
    delta_sub: Optional[Mapping[str, Any]] = None,
) -> bool:
    tao_rao = int(sub["subnet_tao_pool_rao"])
    ain_rao = int(sub["subnet_alpha_in_rao"])
    aout_rao = int(sub["subnet_alpha_out_rao"])
    ratio_bps = (aout_rao * BPS_DENOMINATOR) // max(1, ain_rao)
    act = int(sub["active_neurons"])
    tempo = int(sub["tempo_blocks"])
    t1 = _top1_bps(sub)
    t3 = _top3_bps(sub)

    d_tao_bps = int(delta_sub.get("tao_pool_delta_bps", 0)) if delta_sub is not None else 0
    d_ovh_bps = int(delta_sub.get("alpha_overhang_delta_bps", 0)) if delta_sub is not None else 0
    d_spot_bps = int(delta_sub.get("spot_price_delta_bps", 0)) if delta_sub is not None else 0
    hhi_t1 = int(delta_sub.get("hhi_t1_bps", 0)) if delta_sub is not None else int(sub.get("hhi_bps", 0))

    if pred_id == "V60_001":
        return tao_rao >= 45_000 * RAO_PER_TAO and t1 >= 4_500
    if pred_id == "V60_002":
        return tao_rao >= 30_000 * RAO_PER_TAO and aout_rao >= 3_600_000 * RAO_PER_TAO and t3 >= 8_600
    if pred_id == "V60_003":
        return tao_rao >= 45_000 * RAO_PER_TAO and t3 >= 7_700
    if pred_id == "V60_004":
        return tao_rao >= 45_000 * RAO_PER_TAO and aout_rao >= 3_600_000 * RAO_PER_TAO and d_tao_bps >= -20
    if pred_id == "V60_005":
        return tao_rao >= 55_000 * RAO_PER_TAO and ratio_bps >= 11_500 and act <= 13
    if pred_id == "V60_006":
        return t1 >= 5_000 and tao_rao >= 25_000 * RAO_PER_TAO
    if pred_id == "V60_007":
        return t1 >= 5_000 and act <= 12
    if pred_id == "V60_008":
        return hhi_t1 >= 3_800 and act <= 12
    if pred_id == "V60_009":
        return t1 >= 7_000 and act <= 16
    if pred_id == "V60_010":
        return t3 >= 8_900 and act <= 16
    if pred_id == "V60_011":
        return tao_rao >= 30_000 * RAO_PER_TAO and abs(d_tao_bps) >= 10
    if pred_id == "V60_012":
        return tao_rao >= 33_000 * RAO_PER_TAO and abs(d_ovh_bps) >= 22
    if pred_id == "V60_013":
        return tao_rao >= 50_000 * RAO_PER_TAO and abs(d_spot_bps) >= 10
    if pred_id == "V60_014":
        return tao_rao >= 45_000 * RAO_PER_TAO and ratio_bps >= 14_000
    if pred_id == "V60_015":
        return tao_rao >= 30_000 * RAO_PER_TAO and hhi_t1 >= 3_300
    if pred_id == "V60_016":
        return tao_rao >= 45_000 * RAO_PER_TAO and aout_rao >= 3_600_000 * RAO_PER_TAO and t1 >= 2_750
    if pred_id == "V60_017":
        return tao_rao >= 50_000 * RAO_PER_TAO and aout_rao >= 3_500_000 * RAO_PER_TAO
    if pred_id == "V60_018":
        return t1 >= 6_500 and act <= 16
    if pred_id == "V60_019":
        return tao_rao >= 50_000 * RAO_PER_TAO and t3 >= 8_500
    if pred_id == "V60_020":
        return ain_rao >= 3_100_000 * RAO_PER_TAO and t1 >= 4_000
    if pred_id == "V60_021":
        return tao_rao >= 55_000 * RAO_PER_TAO and act <= 13
    if pred_id == "V60_022":
        return ain_rao >= 3_100_000 * RAO_PER_TAO and tao_rao >= 19_000 * RAO_PER_TAO
    if pred_id == "V60_023":
        return act <= 10 and t3 >= 8_700
    if pred_id == "V60_024":
        return act <= 10 and tao_rao >= 19_000 * RAO_PER_TAO
    if pred_id == "V60_025":
        return (tempo != 360) or (t1 >= 7_000)
    return False


V60_RULE_SPECS: Tuple[V60RuleSpec, ...] = (
    # =========================================================================
    # Domain F: Cross-Pallet Staking, Move/Transfer & Coldkey Chains (001..005)
    # =========================================================================
    V60RuleSpec(
        rule_id="VS-V60-001",
        suite_index=1,
        suite_key="suite_01_cross_pallet_move_coldkey_race",
        domain="CROSS_PALLET_STAKING_GRAPH",
        name="CrossPalletMoveStakeToSwapColdkeyRaceChain",
        severity="CRITICAL",
        security_severity="9.8",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "interproc-graph", "move-stake", "coldkey-swap"),
        short_desc="Cross-pallet move_stake -> schedule_swap_coldkey call chain omits atomic stake freeze, dual-pool k-lock, >= 36000-block swap barrier, multisig quorum, or zero-drift reconciliation.",
        full_desc="Detects interprocedural cross-extrinsic attack chains spanning pallet_subtensor::move_stake, pallet_dtao_amm::reserve_pool, and pallet_subtensor::schedule_swap_coldkey where an attacker migrates stake mid-arbitration without an atomic freeze lock, dual-pool constant-product invariant, 5-day (36,000-block) swap barrier, multisig quorum proof, or exact zero-rao conservation.",
        pallets_crossed=("pallet_subtensor::move_stake", "pallet_dtao_amm::reserve_pool", "pallet_subtensor::schedule_swap_coldkey"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_f_staking_entry.py",
        entry_fn="entry_cross_pallet_move_and_swap_v60",
        router_file="routers/domain_f_staking_router.py",
        router_fn="route_move_to_coldkey_swap_v60",
        guard_file="guards/domain_f_staking_guards.py",
        guard_fn="guard_v60_001_move_coldkey_race",
        sink_file="sinks/domain_f_staking_sinks.py",
        sink_fn="sink_move_to_coldkey_swap_v60",
        exposure_field="exposed_v60_001_move_coldkey_race_rao",
        finney_reason="HIGH_TVL_CONCENTRATED_CROSS_PALLET_MOVE_COLDKEY_RACE_CHAIN",
        finney_pred_id="V60_001",
        finney_desc="high-TVL concentrated cross-pallet move_stake -> schedule_swap_coldkey race chain (TAO >= 45,000, top1 >= 4500 bps)",
        sarif_line_base=17100,
        exposure_divisor=120,
        params=(
            ParamSpec("v60_001_freeze_stake_during_coldkey_swap", "bool_true", True, False, "V60_001_STAKE_UNFROZEN_DURING_SWAP"),
            ParamSpec("v60_001_enforce_dual_pool_k_across_hops", "bool_true", True, False, "V60_001_DUAL_POOL_K_UNLOCKED"),
            ParamSpec("v60_001_min_coldkey_swap_barrier_blocks", "int_min", 36000, 120, "V60_001_SWAP_BARRIER_COLLAPSED", min_val=36000),
            ParamSpec("v60_001_min_multisig_quorum_signers", "int_range", 2, 1, "V60_001_MULTISIG_QUORUM_WEAKENED", min_val=2, max_val=9),
            ParamSpec("v60_001_enforce_cross_hop_zero_rao_drift", "bool_true", True, False, "V60_001_CROSS_HOP_DRIFT_UNCHECKED"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-002",
        suite_index=2,
        suite_key="suite_02_multihop_stake_swap_arb_loop",
        domain="CROSS_PALLET_STAKING_GRAPH",
        name="MultiHopAddRemoveSwapStakeArbitrageLoopChain",
        severity="CRITICAL",
        security_severity="9.7",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "interproc-graph", "swap-stake", "dtao-arb"),
        short_desc="3-hop add_stake_limit -> swap_stake_limit -> remove_stake_limit loop omits <= 150 bps cumulative slippage cap, monotonic k-invariant, >= 2-tempo cooldown, partial-fill block, or >= 1000 TAO solvency floor.",
        full_desc="Detects interprocedural multi-hop staking arbitrage loops chaining add_stake_limit, swap_stake_limit, and remove_stake_limit across multiple subnets within one tempo without cumulative slippage bounding (<= 150 bps), per-hop constant-product k monotonicity, 2-tempo round-trip cooldown, atomic non-partial execution, or pool solvency floor.",
        pallets_crossed=("pallet_subtensor::add_stake_limit", "pallet_subtensor::swap_stake_limit", "pallet_subtensor::remove_stake_limit"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_f_staking_entry.py",
        entry_fn="entry_multihop_stake_swap_loop_v60",
        router_file="routers/domain_f_staking_router.py",
        router_fn="route_multihop_stake_swap_loop_v60",
        guard_file="guards/domain_f_staking_guards.py",
        guard_fn="guard_v60_002_multihop_arb_loop",
        sink_file="sinks/domain_f_staking_sinks.py",
        sink_fn="sink_multihop_stake_swap_loop_v60",
        exposure_field="exposed_v60_002_multihop_arb_loop_rao",
        finney_reason="DEEP_ALPHA_OUT_MULTIHOP_STAKE_SWAP_ARB_LOOP_CHAIN",
        finney_pred_id="V60_002",
        finney_desc="deep alpha_out concentrated 3-hop add/swap/remove stake arbitrage chain (TAO >= 30,000, alpha_out >= 3.6M, top3 >= 8600 bps)",
        sarif_line_base=17200,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_002_max_cumulative_hop_slippage_bps", "int_max", 150, 3200, "V60_002_CUMULATIVE_SLIPPAGE_UNBOUNDED", max_val=150),
            ParamSpec("v60_002_enforce_monotonic_k_every_hop", "bool_true", True, False, "V60_002_MONOTONIC_K_DISABLED"),
            ParamSpec("v60_002_min_roundtrip_cooldown_tempos", "int_range", 2, 0, "V60_002_ROUNDTRIP_COOLDOWN_COLLAPSED", min_val=2, max_val=100),
            ParamSpec("v60_002_allow_partial_multihop_fill", "bool_false", False, True, "V60_002_PARTIAL_MULTIHOP_FILL_ENABLED"),
            ParamSpec("v60_002_min_pool_solvency_floor_tao_rao", "int_min", 1_000_000_000_000, 0, "V60_002_SOLVENCY_FLOOR_COLLAPSED", min_val=1_000_000_000_000),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-003",
        suite_index=3,
        suite_key="suite_03_proxy_announce_unstake_all_drain",
        domain="CROSS_PALLET_STAKING_GRAPH",
        name="CrossPalletProxyAnnounceToUnstakeAllDrainChain",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-269",
        tags=("security", "external/cwe/cwe-269", "bittensor", "interproc-graph", "pallet-proxy", "unstake-all"),
        short_desc="Cross-pallet pallet_proxy::announce -> unstake_all_alpha -> transfer_stake chain permits ProxyType::Any, < 360-block delay, > 1000 bps per-tempo drain, call-hash drift, or missing coldkey revoke hook.",
        full_desc="Detects cross-pallet privilege escalation chains where an announced proxy bypasses ProxyType::Staking scope restrictions and executes unstake_all_alpha followed by transfer_stake without a >= 360-block challenge delay, <= 1000 bps tempo drain cap, exact call-hash binding, or emergency coldkey revocation.",
        pallets_crossed=("pallet_proxy::announce", "pallet_subtensor::unstake_all_alpha", "pallet_subtensor::transfer_stake"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_f_staking_entry.py",
        entry_fn="entry_proxy_announce_unstake_drain_v60",
        router_file="routers/domain_f_staking_router.py",
        router_fn="route_proxy_announce_unstake_v60",
        guard_file="guards/domain_f_staking_guards.py",
        guard_fn="guard_v60_003_proxy_unstake_drain",
        sink_file="sinks/domain_f_staking_sinks.py",
        sink_fn="sink_proxy_announce_unstake_v60",
        exposure_field="exposed_v60_003_proxy_unstake_drain_rao",
        finney_reason="HIGH_TVL_TOP3_PROXY_ANNOUNCE_UNSTAKE_ALL_DRAIN_CHAIN",
        finney_pred_id="V60_003",
        finney_desc="high-TVL proxy::announce -> unstake_all_alpha -> transfer_stake drain chain (TAO >= 45,000, top3 >= 7700 bps)",
        sarif_line_base=17300,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_003_forbid_proxy_type_any_on_stake", "bool_true", True, False, "V60_003_PROXY_TYPE_ANY_ALLOWED"),
            ParamSpec("v60_003_min_proxy_challenge_delay_blocks", "int_min", 360, 0, "V60_003_PROXY_CHALLENGE_DELAY_BYPASSED", min_val=360),
            ParamSpec("v60_003_max_tempo_unstake_drain_bps", "int_max", 1000, 9500, "V60_003_TEMPO_UNSTAKE_DRAIN_UNBOUNDED", max_val=1000),
            ParamSpec("v60_003_enforce_exact_call_hash_binding", "bool_true", True, False, "V60_003_CALL_HASH_SUBSTITUTION_OPEN"),
            ParamSpec("v60_003_require_coldkey_revoke_circuit", "bool_true", True, False, "V60_003_COLDKEY_REVOKE_DISABLED"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-004",
        suite_index=4,
        suite_key="suite_04_multiblock_autostake_recycle_fee_evasion",
        domain="CROSS_PALLET_STAKING_GRAPH",
        name="MultiBlockAutoStakeRecyclingFeeEvasionChain",
        severity="HIGH",
        security_severity="8.9",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "interproc-graph", "auto-stake", "recycle-alpha"),
        short_desc="Multi-block recycle_alpha -> set_auto_stake -> dust-split chain disables ceil-fee rounding, drops < 0.001 TAO floor, allows > 5 ops/block, < 5 bps fee, or cross-block fee drift.",
        full_desc="Detects multi-block fee-evasion chains interleaving recycle_alpha and set_auto_stake micro-splits across consecutive blocks to round protocol fees to zero without exact integer ceiling fee math, a >= 1,000,000 rao dust floor, <= 5 splits/block cap, >= 5 bps protocol fee, or multi-block conservation.",
        pallets_crossed=("pallet_subtensor::recycle_alpha", "pallet_subtensor::set_auto_stake", "pallet_dtao_amm::fee_vault"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_f_staking_entry.py",
        entry_fn="entry_multiblock_autostake_recycle_v60",
        router_file="routers/domain_f_staking_router.py",
        router_fn="route_multiblock_autostake_recycle_v60",
        guard_file="guards/domain_f_staking_guards.py",
        guard_fn="guard_v60_004_autostake_fee_evasion",
        sink_file="sinks/domain_f_staking_sinks.py",
        sink_fn="sink_multiblock_autostake_recycle_v60",
        exposure_field="exposed_v60_004_autostake_fee_evasion_rao",
        finney_reason="DEEP_POOL_MULTIBLOCK_AUTOSTAKE_RECYCLE_FEE_EVASION_CHAIN",
        finney_pred_id="V60_004",
        finney_desc="deep-pool multi-block recycle_alpha -> set_auto_stake fee-evasion chain (TAO >= 45,000, alpha_out >= 3.6M, T0->T1 active)",
        sarif_line_base=17400,
        exposure_divisor=130,
        params=(
            ParamSpec("v60_004_enforce_multiblock_ceil_fee_rao", "bool_true", True, False, "V60_004_CEIL_FEE_ROUNDING_DISABLED"),
            ParamSpec("v60_004_min_autostake_dust_floor_rao", "int_min", 1_000_000, 1, "V60_004_DUST_FLOOR_COLLAPSED", min_val=1_000_000),
            ParamSpec("v60_004_max_recycle_splits_per_block", "int_max", 5, 128, "V60_004_BLOCK_SPLIT_CAP_UNBOUNDED", max_val=5),
            ParamSpec("v60_004_min_protocol_fee_floor_bps", "int_range", 5, 0, "V60_004_PROTOCOL_FEE_FLOOR_ZERO", min_val=5, max_val=100),
            ParamSpec("v60_004_verify_multiblock_fee_conservation", "bool_true", True, False, "V60_004_FEE_CONSERVATION_DISABLED"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-005",
        suite_index=5,
        suite_key="suite_05_root_register_claim_type_siphon",
        domain="CROSS_PALLET_STAKING_GRAPH",
        name="RootRegisterToAlphaClaimTypeSiphonChain",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "interproc-graph", "root-register", "claim-type"),
        short_desc="Cross-subnet root_register (SN0) -> set_root_claim_type -> recycle_alpha chain exceeds 1800 bps root weight, < 7200-block claim timelock, > 2500 bps emission share, or drops 0-rao conservation.",
        full_desc="Detects cross-subnet root-to-alpha dividend siphoning chains linking SN0 root_register, set_root_claim_type switching, and recycle_alpha overhang sweeps without a <= 1800 bps root weight ceiling, >= 7200-block claim-type timelock, <= 2500 bps subnet emission cap, origin coldkey binding, or exact zero-rao dividend reconciliation.",
        pallets_crossed=("pallet_subtensor::root_register", "pallet_subtensor::set_root_claim_type", "pallet_subtensor::recycle_alpha"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_f_staking_entry.py",
        entry_fn="entry_root_register_claim_siphon_v60",
        router_file="routers/domain_f_staking_router.py",
        router_fn="route_root_claim_to_recycle_v60",
        guard_file="guards/domain_f_staking_guards.py",
        guard_fn="guard_v60_005_root_claim_siphon",
        sink_file="sinks/domain_f_staking_sinks.py",
        sink_fn="sink_root_claim_to_recycle_v60",
        exposure_field="exposed_v60_005_root_claim_siphon_rao",
        finney_reason="HIGH_TVL_OVERHANG_ROOT_REGISTER_CLAIM_SIPHON_CHAIN",
        finney_pred_id="V60_005",
        finney_desc="high-TVL overhang root_register -> set_root_claim_type -> recycle_alpha siphon chain (TAO >= 55,000, ratio >= 1.15x, active <= 13)",
        sarif_line_base=17500,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_005_max_root_tao_weight_bps", "int_max", 1800, 6500, "V60_005_ROOT_WEIGHT_CEILING_BREACHED", max_val=1800),
            ParamSpec("v60_005_min_claim_type_timelock_blocks", "int_min", 7200, 0, "V60_005_CLAIM_TYPE_TIMELOCK_COLLAPSED", min_val=7200),
            ParamSpec("v60_005_max_single_subnet_emission_bps", "int_max", 2500, 7500, "V60_005_SUBNET_EMISSION_CAP_BREACHED", max_val=2500),
            ParamSpec("v60_005_require_root_coldkey_origin_sig", "bool_true", True, False, "V60_005_ROOT_ORIGIN_SIG_DISABLED"),
            ParamSpec("v60_005_enforce_root_dividend_zero_drift", "bool_true", True, False, "V60_005_ROOT_DIVIDEND_DRIFT_UNCHECKED"),
        ),
    ),

    # =========================================================================
    # Domain G: Interprocedural Childkey DAG & Yuma Consensus Chains (006..010)
    # =========================================================================
    V60RuleSpec(
        rule_id="VS-V60-006",
        suite_index=6,
        suite_key="suite_06_multihop_childkey_cascade_cycle",
        domain="CHILDKEY_YUMA_INTERPROC_GRAPH",
        name="MultiHopChildkeyTakeCascadeAndCycleEscalationChain",
        severity="CRITICAL",
        security_severity="9.7",
        cwe="CWE-269",
        tags=("security", "external/cwe/cwe-269", "bittensor", "interproc-graph", "childkey-dag", "take-cascade"),
        short_desc="Multi-hop set_children -> set_childkey_take delegation chain omits DFS cycle rejection, depth <= 3 bound, <= 1800 bps compounded take cap, >= 7200-block cooldown, or exact u16 proportion sum.",
        full_desc="Detects interprocedural multi-hop childkey delegation escalation chains composing set_children and set_childkey_take across parent/child/grandchild hotkeys without DFS acyclicity verification, delegation depth bounding (<= 3), compounded take ceiling (<= 1800 bps), 7,200-block cooldown, or valid [1, 65535] u16 proportion conservation.",
        pallets_crossed=("pallet_subtensor::set_children", "pallet_subtensor::set_childkey_take", "pallet_yuma::dividend_router"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_g_childkey_yuma_entry.py",
        entry_fn="entry_multihop_childkey_cascade_v60",
        router_file="routers/domain_g_childkey_yuma_router.py",
        router_fn="route_childkey_dag_cascade_v60",
        guard_file="guards/domain_g_childkey_yuma_guards.py",
        guard_fn="guard_v60_006_childkey_cascade_cycle",
        sink_file="sinks/domain_g_childkey_yuma_sinks.py",
        sink_fn="sink_childkey_dag_cascade_v60",
        exposure_field="exposed_v60_006_childkey_cascade_rao",
        finney_reason="MAJORITY_STAKE_MULTIHOP_CHILDKEY_CASCADE_CYCLE_CHAIN",
        finney_pred_id="V60_006",
        finney_desc="majority-stake multi-hop set_children -> set_childkey_take DAG cycle chain (top1 >= 5000 bps, TAO >= 25,000)",
        sarif_line_base=17600,
        exposure_divisor=120,
        params=(
            ParamSpec("v60_006_enforce_childkey_dfs_acyclic", "bool_true", True, False, "V60_006_CHILDKEY_CYCLE_DETECTION_DISABLED"),
            ParamSpec("v60_006_max_childkey_hop_depth", "int_max", 3, 16, "V60_006_CHILDKEY_DEPTH_UNBOUNDED", max_val=3),
            ParamSpec("v60_006_max_compounded_take_bps", "int_max", 1800, 5400, "V60_006_COMPOUNDED_TAKE_CAP_BREACHED", max_val=1800),
            ParamSpec("v60_006_min_childkey_cooldown_blocks", "int_min", 7200, 0, "V60_006_CHILDKEY_COOLDOWN_COLLAPSED", min_val=7200),
            ParamSpec("v60_006_enforce_u16_proportion_sum_exact", "bool_true", True, False, "V60_006_U16_PROPORTION_SUM_INVALID"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-007",
        suite_index=7,
        suite_key="suite_07_cross_tempo_hotkey_swap_yuma_bond",
        domain="CHILDKEY_YUMA_INTERPROC_GRAPH",
        name="CrossTempoHotkeySwapToYumaBondHijackChain",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "interproc-graph", "hotkey-swap", "yuma-bonds"),
        short_desc="Cross-tempo swap_hotkey -> set_weights -> Yuma bond inheritance chain skips pending weight flush, unbonded EMA reset, >= 2-tempo barrier, destination sig proof, or delegation freeze.",
        full_desc="Detects cross-tempo hotkey-swap bond hijacking chains where swap_hotkey transfers accumulated Yuma consensus bonds into a freshly rotated hotkey prior to set_weights settlement without flushing pending weights, resetting unbonded EMA, enforcing a >= 2-tempo swap epoch barrier, verifying destination ownership, or freezing delegation.",
        pallets_crossed=("pallet_subtensor::swap_hotkey", "pallet_subtensor::set_weights", "pallet_yuma::bond_ema"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_g_childkey_yuma_entry.py",
        entry_fn="entry_cross_tempo_hotkey_bond_hijack_v60",
        router_file="routers/domain_g_childkey_yuma_router.py",
        router_fn="route_hotkey_swap_to_yuma_bond_v60",
        guard_file="guards/domain_g_childkey_yuma_guards.py",
        guard_fn="guard_v60_007_hotkey_swap_bond",
        sink_file="sinks/domain_g_childkey_yuma_sinks.py",
        sink_fn="sink_hotkey_swap_to_yuma_bond_v60",
        exposure_field="exposed_v60_007_hotkey_swap_bond_rao",
        finney_reason="SMALL_COMMITTEE_CROSS_TEMPO_HOTKEY_SWAP_BOND_HIJACK_CHAIN",
        finney_pred_id="V60_007",
        finney_desc="small-committee cross-tempo swap_hotkey -> Yuma bond hijack chain (top1 >= 5000 bps, active <= 12)",
        sarif_line_base=17700,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_007_flush_pending_weights_on_swap", "bool_true", True, False, "V60_007_PENDING_WEIGHTS_CARRIED_OVER"),
            ParamSpec("v60_007_reset_unbonded_ema_on_swap", "bool_true", True, False, "V60_007_STALE_BOND_EMA_INHERITED"),
            ParamSpec("v60_007_min_swap_epoch_barrier_tempos", "int_range", 2, 0, "V60_007_SWAP_EPOCH_BARRIER_BYPASSED", min_val=2, max_val=64),
            ParamSpec("v60_007_require_dest_hotkey_ownership_sig", "bool_true", True, False, "V60_007_DEST_OWNERSHIP_SIG_MISSING"),
            ParamSpec("v60_007_freeze_delegation_across_swap", "bool_true", True, False, "V60_007_DELEGATION_UNFROZEN_ON_SWAP"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-008",
        suite_index=8,
        suite_key="suite_08_cross_mecid_crv3_liquid_alpha_collusion",
        domain="CHILDKEY_YUMA_INTERPROC_GRAPH",
        name="CrossMechanismCrv3BatchToLiquidAlphaCollusionChain",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-345",
        tags=("security", "external/cwe/cwe-345", "bittensor", "interproc-graph", "crv3-batch", "liquid-alpha"),
        short_desc="Cross-mechanism batch_commit_crv3_weights -> reveal_mechanism_weights -> LiquidAlpha chain omits mecid salt binding, Drand verify, <= 9200 bps cosine cap, <= 58982 alpha_high, or >= 4-tempo warmup.",
        full_desc="Detects cross-mechanism weight-copying and Liquid-Alpha bond collusion chains connecting batch_commit_crv3_weights, reveal_mechanism_weights, and LiquidAlpha bond scoring without per-mecid 256-bit salt domain separation, Drand beacon verification, <= 9200 bps lagged cosine collusion ceiling, <= 58982 liquid_alpha_high_u16 cap, or >= 4-tempo warmup.",
        pallets_crossed=("pallet_subtensor::batch_commit_crv3_weights", "pallet_subtensor::reveal_mechanism_weights", "pallet_yuma::liquid_alpha"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_g_childkey_yuma_entry.py",
        entry_fn="entry_cross_mecid_crv3_collusion_v60",
        router_file="routers/domain_g_childkey_yuma_router.py",
        router_fn="route_crv3_batch_to_liquid_alpha_v60",
        guard_file="guards/domain_g_childkey_yuma_guards.py",
        guard_fn="guard_v60_008_crv3_liquid_alpha",
        sink_file="sinks/domain_g_childkey_yuma_sinks.py",
        sink_fn="sink_crv3_batch_to_liquid_alpha_v60",
        exposure_field="exposed_v60_008_crv3_collusion_rao",
        finney_reason="HIGH_HHI_CROSS_MECID_CRV3_LIQUID_ALPHA_COLLUSION_CHAIN",
        finney_pred_id="V60_008",
        finney_desc="high-HHI cross-mechanism CRv3 -> LiquidAlpha collusion chain (HHI >= 3800 bps, active <= 12)",
        sarif_line_base=17800,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_008_bind_mecid_salt_domain_sep", "bool_true", True, False, "V60_008_MECID_SALT_DOMAIN_SEP_MISSING"),
            ParamSpec("v60_008_verify_drand_bls_beacon_sig", "bool_true", True, False, "V60_008_DRAND_BEACON_VERIFY_DISABLED"),
            ParamSpec("v60_008_max_lagged_copy_cosine_bps", "int_max", 9200, 9950, "V60_008_COPY_COSINE_CAP_BREACHED", max_val=9200),
            ParamSpec("v60_008_max_liquid_alpha_high_u16", "int_max", 58982, 65535, "V60_008_LIQUID_ALPHA_HIGH_SATURATED", max_val=58982),
            ParamSpec("v60_008_min_liquid_alpha_warmup_tempos", "int_range", 4, 0, "V60_008_WARMUP_TEMPOS_COLLAPSED", min_val=4, max_val=64),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-009",
        suite_index=9,
        suite_key="suite_09_multiblock_yuma_weights_bonds_reset",
        domain="CHILDKEY_YUMA_INTERPROC_GRAPH",
        name="MultiBlockYumaMinMaxWeightsAndBondsResetCaptureChain",
        severity="HIGH",
        security_severity="8.8",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "interproc-graph", "bonds-reset", "yuma-monopoly"),
        short_desc="Multi-block set_min_allowed_weights -> BondsResetOn -> set_weights chain permits < 4 weight targets, < 7200-block notice, kappa < 32768, > 3500 bps single-UID weight, or skipped C_j clipping.",
        full_desc="Detects multi-block Yuma governance-to-consensus capture chains combining set_min_allowed_weights lowering, unannounced BondsResetOn bond wipes, and concentrated set_weights submissions without a >= 4-target quorum, >= 7,200-block notice timelock, kappa >= 32768 tie protection, <= 3500 bps single-UID cap, or stake-weighted median C_j clipping.",
        pallets_crossed=("pallet_subtensor::set_min_allowed_weights", "pallet_subtensor::set_bonds_reset_on", "pallet_yuma::consensus_clip"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_g_childkey_yuma_entry.py",
        entry_fn="entry_multiblock_yuma_bonds_reset_v60",
        router_file="routers/domain_g_childkey_yuma_router.py",
        router_fn="route_min_weights_to_bonds_reset_v60",
        guard_file="guards/domain_g_childkey_yuma_guards.py",
        guard_fn="guard_v60_009_yuma_bonds_reset",
        sink_file="sinks/domain_g_childkey_yuma_sinks.py",
        sink_fn="sink_min_weights_to_bonds_reset_v60",
        exposure_field="exposed_v60_009_yuma_bonds_reset_rao",
        finney_reason="SUPERMAJORITY_MULTIBLOCK_YUMA_BONDS_RESET_CAPTURE_CHAIN",
        finney_pred_id="V60_009",
        finney_desc="supermajority multi-block set_min_allowed_weights -> BondsResetOn capture chain (top1 >= 7000 bps, active <= 16)",
        sarif_line_base=17900,
        exposure_divisor=130,
        params=(
            ParamSpec("v60_009_min_allowed_weight_targets", "int_min", 4, 1, "V60_009_MIN_WEIGHT_TARGETS_MONOPOLY", min_val=4),
            ParamSpec("v60_009_min_bonds_reset_notice_blocks", "int_min", 7200, 0, "V60_009_BONDS_RESET_NOTICE_BYPASSED", min_val=7200),
            ParamSpec("v60_009_min_yuma_kappa_u16", "int_range", 32768, 32767, "V60_009_YUMA_KAPPA_TIE_GAP", min_val=32768, max_val=65535),
            ParamSpec("v60_009_max_single_uid_weight_bps", "int_max", 3500, 10000, "V60_009_SINGLE_UID_WEIGHT_SATURATED", max_val=3500),
            ParamSpec("v60_009_enforce_median_cj_clipping", "bool_true", True, False, "V60_009_MEDIAN_CJ_CLIPPING_DISABLED"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-010",
        suite_index=10,
        suite_key="suite_10_vpermit_u16_dividend_dust_siphon",
        domain="CHILDKEY_YUMA_INTERPROC_GRAPH",
        name="MultiValidatorU16DividendDustAndVpermitTieBreakSiphonChain",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "interproc-graph", "vpermit", "u16-dividend"),
        short_desc="Cross-stage vpermit Top-64 -> u16==65535 norm -> dividend payout chain allows NaN/Inf, non-deterministic tie-break, < 1000 TAO vpermit floor, zero-denom panic, or nonzero rao drift.",
        full_desc="Detects multi-stage validator-permit and dividend accounting chains piping vpermit Top-64 selection through u16==65535 weight normalization into integer rao dividend distribution without finite-score checks, deterministic tie-breaking, >= 1,000 TAO vpermit stake floor, non-zero denominator guard, or exact divmod 0-rao remainder reconciliation.",
        pallets_crossed=("pallet_subtensor::vpermit_top64", "pallet_yuma::u16_normalize", "pallet_yuma::dividend_payout"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_g_childkey_yuma_entry.py",
        entry_fn="entry_vpermit_u16_dividend_siphon_v60",
        router_file="routers/domain_g_childkey_yuma_router.py",
        router_fn="route_vpermit_to_dividend_payout_v60",
        guard_file="guards/domain_g_childkey_yuma_guards.py",
        guard_fn="guard_v60_010_vpermit_dividend",
        sink_file="sinks/domain_g_childkey_yuma_sinks.py",
        sink_fn="sink_vpermit_to_dividend_payout_v60",
        exposure_field="exposed_v60_010_vpermit_dividend_rao",
        finney_reason="TOP3_COALITION_VPERMIT_U16_DIVIDEND_DUST_SIPHON_CHAIN",
        finney_pred_id="V60_010",
        finney_desc="top-3 coalition vpermit Top-64 -> u16 dividend dust siphon chain (top3 >= 8900 bps, active <= 16)",
        sarif_line_base=18000,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_010_reject_non_finite_scores", "bool_true", True, False, "V60_010_NAN_INF_SCORES_ACCEPTED"),
            ParamSpec("v60_010_deterministic_top64_tiebreak", "bool_true", True, False, "V60_010_NONDETERMINISTIC_VPERMIT_TIEBREAK"),
            ParamSpec("v60_010_min_vpermit_alpha_stake_rao", "int_min", 1_000_000_000_000, 0, "V60_010_VPERMIT_STAKE_FLOOR_COLLAPSED", min_val=1_000_000_000_000),
            ParamSpec("v60_010_enforce_u16_exact_65535_sum", "bool_true", True, False, "V60_010_U16_NORM_SUM_MISMATCH"),
            ParamSpec("v60_010_enforce_divmod_zero_rao_drift", "bool_true", True, False, "V60_010_DIVIDEND_DUST_DRIFT_NONZERO"),
        ),
    ),

    # =========================================================================
    # Domain H: Multi-Block dTAO AMM, CLMM & Moving-Alpha Replay (011..015)
    # =========================================================================
    V60RuleSpec(
        rule_id="VS-V60-011",
        suite_index=11,
        suite_key="suite_11_multiblock_dtao_twap_sandwich_compound",
        domain="DTAO_AMM_MULTIBLOCK_REPLAY",
        name="MultiBlockDtaoTwapDriftAndSandwichCompoundChain",
        severity="CRITICAL",
        security_severity="9.8",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "multiblock-replay", "dtao-amm", "sandwich-mev"),
        short_desc="Multi-block add_stake_limit -> victim swap -> remove_stake_limit replay chain omits <= 100 bps TWAP guard, <= 100 bps slippage cap, allow_partial=False, k_after>=k_before, or >= 2-block commit lock.",
        full_desc="Detects multi-block dTAO AMM sandwich-compounding chains replayed across Finney Block #9,800,186 -> #9,803,883 reserves where repeated front-run/back-run pairs compound victim price impact without <= 100 bps TWAP deviation bounds, <= 100 bps slippage caps, atomic non-partial fills, strict k_after >= k_before monotonicity, or >= 2-block entry commit locks.",
        pallets_crossed=("pallet_dtao_amm::add_stake_limit", "pallet_dtao_amm::twap_oracle", "pallet_dtao_amm::remove_stake_limit"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_h_dtao_replay_entry.py",
        entry_fn="entry_multiblock_dtao_sandwich_v60",
        router_file="routers/domain_h_dtao_replay_router.py",
        router_fn="route_multiblock_twap_sandwich_v60",
        guard_file="guards/domain_h_dtao_replay_guards.py",
        guard_fn="guard_v60_011_multiblock_sandwich",
        sink_file="sinks/domain_h_dtao_replay_sinks.py",
        sink_fn="sink_multiblock_twap_sandwich_v60",
        exposure_field="exposed_v60_011_multiblock_sandwich_rao",
        finney_reason="ACTIVE_DELTA_MULTIBLOCK_DTAO_TWAP_SANDWICH_CHAIN",
        finney_pred_id="V60_011",
        finney_desc="active T0->T1 reserve-delta multi-block dTAO TWAP sandwich chain (TAO >= 30,000, |tao_delta| >= 10 bps)",
        sarif_line_base=18100,
        exposure_divisor=120,
        params=(
            ParamSpec("v60_011_max_twap_deviation_bps", "int_max", 100, 2400, "V60_011_TWAP_DEVIATION_UNBOUNDED", max_val=100),
            ParamSpec("v60_011_max_sandwich_slippage_bps", "int_max", 100, 1800, "V60_011_SANDWICH_SLIPPAGE_UNBOUNDED", max_val=100),
            ParamSpec("v60_011_allow_partial_amm_fill", "bool_false", False, True, "V60_011_PARTIAL_FILL_ENABLED"),
            ParamSpec("v60_011_enforce_k_monotonic_all_blocks", "bool_true", True, False, "V60_011_K_MONOTONIC_DISABLED"),
            ParamSpec("v60_011_min_entry_commit_window_blocks", "int_range", 2, 0, "V60_011_COMMIT_WINDOW_COLLAPSED", min_val=2, max_val=36),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-012",
        suite_index=12,
        suite_key="suite_12_cross_subnet_moving_alpha_ema_poison",
        domain="DTAO_AMM_MULTIBLOCK_REPLAY",
        name="CrossSubnetMovingAlphaEmaPoisonToEmissionDrainChain",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "multiblock-replay", "moving-alpha", "tao-flow"),
        short_desc="Multi-tempo subnet_moving_alpha -> TAO-Flow emission router chain omits <= 1000 bps EMA alpha clamp, <= 360-block staleness cap, <= 500 bps epoch swing cap, EMA pricing, or 0-rao conservation.",
        full_desc="Detects multi-tempo moving_alpha EMA poisoning chains that skew cross-subnet TAO-Flow emissions across 10+ tempos without <= 1000 bps EMA alpha clamping, <= 360-block checkpoint freshness, <= 500 bps per-epoch emission swing limits, EMA-over-spot pricing, or exact zero-rao conservation.",
        pallets_crossed=("pallet_subtensor::subnet_moving_alpha", "pallet_dtao_amm::ema_oracle", "pallet_subtensor::tao_flow_emissions"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_h_dtao_replay_entry.py",
        entry_fn="entry_cross_subnet_moving_alpha_poison_v60",
        router_file="routers/domain_h_dtao_replay_router.py",
        router_fn="route_moving_alpha_to_taoflow_v60",
        guard_file="guards/domain_h_dtao_replay_guards.py",
        guard_fn="guard_v60_012_moving_alpha_ema",
        sink_file="sinks/domain_h_dtao_replay_sinks.py",
        sink_fn="sink_moving_alpha_to_taoflow_v60",
        exposure_field="exposed_v60_012_moving_alpha_ema_rao",
        finney_reason="OVERHANG_SHIFT_MULTITEMPO_MOVING_ALPHA_EMA_POISON_CHAIN",
        finney_pred_id="V60_012",
        finney_desc="T0->T1 overhang-shift multi-tempo moving_alpha EMA -> TAO-Flow drain chain (TAO >= 33,000, |overhang_delta| >= 22 bps)",
        sarif_line_base=18200,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_012_max_ema_alpha_step_bps", "int_max", 1000, 8500, "V60_012_EMA_ALPHA_UNCLAMPED", max_val=1000),
            ParamSpec("v60_012_max_checkpoint_staleness_blocks", "int_max", 360, 7200, "V60_012_STALE_CHECKPOINT_ACCEPTED", max_val=360),
            ParamSpec("v60_012_max_epoch_emission_swing_bps", "int_max", 500, 4200, "V60_012_EMISSION_SWING_UNBOUNDED", max_val=500),
            ParamSpec("v60_012_require_ema_price_not_spot", "bool_true", True, False, "V60_012_MANIPULABLE_SPOT_PRICING_USED"),
            ParamSpec("v60_012_enforce_taoflow_zero_rao_drift", "bool_true", True, False, "V60_012_TAOFLOW_CONSERVATION_DISABLED"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-013",
        suite_index=13,
        suite_key="suite_13_multiblock_clmm_jit_mint_burn_skim",
        domain="DTAO_AMM_MULTIBLOCK_REPLAY",
        name="MultiBlockClmmTickJitMintBurnFeeSkimChain",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "multiblock-replay", "dtao-clmm", "jit-liquidity"),
        short_desc="2-block CLMM add_liquidity -> victim swap -> remove_liquidity JIT skim chain omits >= 10-block LP lock, bounded tick spacing, <= 150 bps tick slip cap, integer fee-growth accounting, or min LP floor.",
        full_desc="Detects multi-block Just-In-Time (JIT) concentrated liquidity fee-skimming chains on dTAO CLMM pools where an attacker mints concentrated tick liquidity immediately before a large swap and burns it on the next block without a >= 10-block LP lock, validated tick spacing, <= 150 bps tick slippage cap, exact integer fee-growth accounting, or minimum liquidity depth floor.",
        pallets_crossed=("pallet_dtao_clmm::add_liquidity", "pallet_dtao_clmm::tick_swap", "pallet_dtao_clmm::remove_liquidity"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_h_dtao_replay_entry.py",
        entry_fn="entry_multiblock_clmm_jit_skim_v60",
        router_file="routers/domain_h_dtao_replay_router.py",
        router_fn="route_clmm_jit_mint_burn_v60",
        guard_file="guards/domain_h_dtao_replay_guards.py",
        guard_fn="guard_v60_013_clmm_jit_skim",
        sink_file="sinks/domain_h_dtao_replay_sinks.py",
        sink_fn="sink_clmm_jit_mint_burn_v60",
        exposure_field="exposed_v60_013_clmm_jit_skim_rao",
        finney_reason="SPOT_VOLATILE_HIGH_TVL_CLMM_JIT_MINT_BURN_SKIM_CHAIN",
        finney_pred_id="V60_013",
        finney_desc="high-TVL T0->T1 spot-price volatile dTAO CLMM JIT mint-burn skim chain (TAO >= 50,000, |spot_delta| >= 10 bps)",
        sarif_line_base=18300,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_013_min_clmm_lp_lock_blocks", "int_min", 10, 0, "V60_013_CLMM_JIT_LP_LOCK_BYPASSED", min_val=10),
            ParamSpec("v60_013_enforce_valid_tick_spacing", "bool_true", True, False, "V60_013_TICK_SPACING_UNCHECKED"),
            ParamSpec("v60_013_max_tick_swap_slippage_bps", "int_max", 150, 2800, "V60_013_TICK_SLIPPAGE_UNBOUNDED", max_val=150),
            ParamSpec("v60_013_enforce_integer_fee_growth_exact", "bool_true", True, False, "V60_013_FEE_GROWTH_FLOAT_DRIFT"),
            ParamSpec("v60_013_min_clmm_position_rao", "int_min", 10_000_000_000, 0, "V60_013_CLMM_POSITION_DUST_FLOOR_ZERO", min_val=10_000_000_000),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-014",
        suite_index=14,
        suite_key="suite_14_multitempo_overhang_drain_cascade",
        domain="DTAO_AMM_MULTIBLOCK_REPLAY",
        name="MultiTempoAlphaOverhangSurgeToPoolDrainCascadeChain",
        severity="HIGH",
        security_severity="8.9",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "multiblock-replay", "burn-alpha", "overhang-drain"),
        short_desc="Multi-tempo burn_alpha -> recycle_alpha -> remove_stake_limit cascade permits > 15000 bps overhang, > 1000 bps/tempo velocity drain, < 1000 TAO reserve floor, < 360-block cooldown, or nonzero drift.",
        full_desc="Detects multi-tempo Alpha overhang reserve-drain cascades combining staggered burn_alpha, recycle_alpha, and remove_stake_limit calls across Finney T0->T1 windows without <= 15000 bps overhang gating, <= 1000 bps/tempo velocity brakes, >= 1,000 TAO reserve solvency floors, >= 360-block unwind cooldowns, or zero-rao drift checks.",
        pallets_crossed=("pallet_subtensor::burn_alpha", "pallet_subtensor::recycle_alpha", "pallet_dtao_amm::remove_stake_limit"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_h_dtao_replay_entry.py",
        entry_fn="entry_multitempo_overhang_drain_v60",
        router_file="routers/domain_h_dtao_replay_router.py",
        router_fn="route_overhang_drain_cascade_v60",
        guard_file="guards/domain_h_dtao_replay_guards.py",
        guard_fn="guard_v60_014_overhang_drain",
        sink_file="sinks/domain_h_dtao_replay_sinks.py",
        sink_fn="sink_overhang_drain_cascade_v60",
        exposure_field="exposed_v60_014_overhang_drain_rao",
        finney_reason="HIGH_OVERHANG_MULTITEMPO_POOL_DRAIN_CASCADE_CHAIN",
        finney_pred_id="V60_014",
        finney_desc="high-overhang multi-tempo burn/recycle/remove pool-drain cascade (TAO >= 45,000, alpha_out/alpha_in >= 1.40x)",
        sarif_line_base=18400,
        exposure_divisor=130,
        params=(
            ParamSpec("v60_014_max_overhang_ratio_gate_bps", "int_max", 15000, 42000, "V60_014_OVERHANG_GATE_UNBOUNDED", max_val=15000),
            ParamSpec("v60_014_max_tempo_velocity_drain_bps", "int_max", 1000, 6000, "V60_014_VELOCITY_BRAKE_DISABLED", max_val=1000),
            ParamSpec("v60_014_min_post_drain_tao_floor_rao", "int_min", 1_000_000_000_000, 0, "V60_014_RESERVE_FLOOR_COLLAPSED", min_val=1_000_000_000_000),
            ParamSpec("v60_014_min_unwind_cooldown_blocks", "int_min", 360, 0, "V60_014_UNWIND_COOLDOWN_COLLAPSED", min_val=360),
            ParamSpec("v60_014_enforce_burn_recycle_zero_drift", "bool_true", True, False, "V60_014_RESERVE_DRIFT_UNCHECKED"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-015",
        suite_index=15,
        suite_key="suite_15_mevshield_utility_batch_straddle",
        domain="DTAO_AMM_MULTIBLOCK_REPLAY",
        name="MevShieldEncryptedMempoolToUtilityBatchStraddleChain",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "multiblock-replay", "mev-shield", "utility-batch"),
        short_desc="Cross-pallet mev_shield::submit_encrypted -> Utility::batch_all tempo-straddle chain allows non-atomic batch, > 0.01 TAO tip MEV, nesting > 2, > 16 calls, or cross-tempo straddling.",
        full_desc="Detects cross-pallet MEV chains combining encrypted MevShield transactions with Utility::batch across tempo boundaries without atomic batch_all revert semantics, <= 10,000,000 rao (0.01 TAO) priority-tip bounds, <= 2 recursive batch depth, <= 16 calls per batch, or strict same-tempo execution pinning.",
        pallets_crossed=("pallet_mev_shield::submit_encrypted", "pallet_utility::batch_all", "pallet_dtao_amm::tempo_boundary"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_h_dtao_replay_entry.py",
        entry_fn="entry_mevshield_batch_straddle_v60",
        router_file="routers/domain_h_dtao_replay_router.py",
        router_fn="route_mevshield_to_batch_v60",
        guard_file="guards/domain_h_dtao_replay_guards.py",
        guard_fn="guard_v60_015_mevshield_batch",
        sink_file="sinks/domain_h_dtao_replay_sinks.py",
        sink_fn="sink_mevshield_to_batch_v60",
        exposure_field="exposed_v60_015_mevshield_batch_rao",
        finney_reason="CONCENTRATED_HIGH_TVL_MEVSHIELD_BATCH_STRADDLE_CHAIN",
        finney_pred_id="V60_015",
        finney_desc="high-TVL concentrated MevShield -> Utility::batch tempo-straddle chain (TAO >= 30,000, HHI >= 3300 bps)",
        sarif_line_base=18500,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_015_require_atomic_batch_all", "bool_true", True, False, "V60_015_NON_ATOMIC_BATCH_ALLOWED"),
            ParamSpec("v60_015_max_priority_tip_rao", "int_max", 10_000_000, 5_000_000_000, "V60_015_PRIORITY_TIP_MEV_UNBOUNDED", max_val=10_000_000),
            ParamSpec("v60_015_max_batch_nesting_depth", "int_max", 2, 12, "V60_015_BATCH_NESTING_UNBOUNDED", max_val=2),
            ParamSpec("v60_015_max_calls_per_batch", "int_max", 16, 256, "V60_015_BATCH_CARDINALITY_DOS", max_val=16),
            ParamSpec("v60_015_forbid_cross_tempo_straddle", "bool_true", True, False, "V60_015_TEMPO_BOUNDARY_STRADDLE_OPEN"),
        ),
    ),

    # =========================================================================
    # Domain I: Subtensor Frontier EVM Precompile Cross-VM Chains (016..020)
    # =========================================================================
    V60RuleSpec(
        rule_id="VS-V60-016",
        suite_index=16,
        suite_key="suite_16_evm_assoc_to_staking_v2_spoof",
        domain="SUBTENSOR_EVM_CROSSVM_GRAPH",
        name="EvmAssociateKeyToStakingPrecompileV2SpoofChain",
        severity="CRITICAL",
        security_severity="9.8",
        cwe="CWE-345",
        tags=("security", "external/cwe/cwe-345", "bittensor", "interproc-graph", "evm-precompile", "cross-vm"),
        short_desc="Cross-VM associate_evm_key -> StakingPrecompileV2 (0x0805) chain omits blake2b_256(b'evm:'||H160) map, DELEGATECALL block, chain_id==964 lock, 10^9 wei-to-rao exactness, or EIP-712 sig.",
        full_desc="Detects cross-VM Substrate-to-EVM spoofing chains linking associate_evm_key (EIP-712) into StakingPrecompileV2 (0x0805) without canonical blake2b_256(b'evm:' || H160) address mapping, DELEGATECALL context rejection, Subtensor Mainnet chain-id 964 enforcement, exact 10^9 wei-to-rao divisibility, or EIP-712 domain verification.",
        pallets_crossed=("pallet_subtensor::associate_evm_key", "evm_precompile_0x0805::staking_v2", "pallet_subtensor::stake_ledger"),
        cross_vm_boundary=True,
        entry_file="entrypoints/domain_i_evm_crossvm_entry.py",
        entry_fn="entry_evm_assoc_staking_v2_spoof_v60",
        router_file="routers/domain_i_evm_crossvm_router.py",
        router_fn="route_evm_assoc_to_staking_v2_v60",
        guard_file="guards/domain_i_evm_crossvm_guards.py",
        guard_fn="guard_v60_016_evm_assoc_staking_v2",
        sink_file="sinks/domain_i_evm_crossvm_sinks.py",
        sink_fn="sink_evm_assoc_to_staking_v2_v60",
        exposure_field="exposed_v60_016_evm_assoc_spoof_rao",
        finney_reason="DEEP_POOL_EVM_ASSOC_TO_STAKING_V2_SPOOF_CHAIN",
        finney_pred_id="V60_016",
        finney_desc="deep-pool cross-VM associate_evm_key -> StakingPrecompileV2 (0x0805) spoof chain (TAO >= 45,000, alpha_out >= 3.6M, top1 >= 2750 bps)",
        sarif_line_base=18600,
        exposure_divisor=120,
        params=(
            ParamSpec("v60_016_enforce_canonical_blake2b_evm_map", "bool_true", True, False, "V60_016_CANONICAL_EVM_MAP_BYPASSED"),
            ParamSpec("v60_016_reject_evm_delegatecall_context", "bool_true", True, False, "V60_016_DELEGATECALL_SPOOF_OPEN"),
            ParamSpec("v60_016_subtensor_evm_chain_id", "int_eq", 964, 1, "V60_016_EVM_CHAIN_ID_MISMATCH"),
            ParamSpec("v60_016_enforce_exact_1e9_wei_to_rao", "bool_true", True, False, "V60_016_WEI_TO_RAO_DUST_LEAK"),
            ParamSpec("v60_016_require_eip712_assoc_signature", "bool_true", True, False, "V60_016_EIP712_ASSOC_SIG_MISSING"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-017",
        suite_index=17,
        suite_key="suite_17_evm_metagraph_oracle_staking_flash_arb",
        domain="SUBTENSOR_EVM_CROSSVM_GRAPH",
        name="EvmMetagraphOracleReadToStakingPrecompileFlashArbChain",
        severity="CRITICAL",
        security_severity="9.7",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "interproc-graph", "evm-0x0802", "evm-0x0805"),
        short_desc="Cross-VM MetagraphPrecompile (0x0802) -> StakingPrecompileV2 (0x0805) -> evm::withdraw flash-arb chain skips EMA oracle, cross-VM reentrancy mutex, <= 8 batch calls, <= 150 bps slip, or k-check.",
        full_desc="Detects atomic cross-VM flash-arbitrage chains reading spot reserves from MetagraphPrecompile (0x0802), executing StakingPrecompileV2 (0x0805) swaps, and exiting via evm::withdraw inside one EVM transaction without EMA oracle pricing, cross-VM reentrancy locks, <= 8 precompile call caps, <= 150 bps slippage limits, or constant-product k checks.",
        pallets_crossed=("evm_precompile_0x0802::metagraph", "evm_precompile_0x0805::staking_v2", "pallet_evm::withdraw"),
        cross_vm_boundary=True,
        entry_file="entrypoints/domain_i_evm_crossvm_entry.py",
        entry_fn="entry_evm_metagraph_flash_arb_v60",
        router_file="routers/domain_i_evm_crossvm_router.py",
        router_fn="route_metagraph_oracle_to_withdraw_v60",
        guard_file="guards/domain_i_evm_crossvm_guards.py",
        guard_fn="guard_v60_017_evm_flash_arb",
        sink_file="sinks/domain_i_evm_crossvm_sinks.py",
        sink_fn="sink_metagraph_oracle_to_withdraw_v60",
        exposure_field="exposed_v60_017_evm_flash_arb_rao",
        finney_reason="DEEP_POOL_EVM_0X0802_TO_0X0805_FLASH_ARB_CHAIN",
        finney_pred_id="V60_017",
        finney_desc="deep-pool cross-VM Metagraph (0x0802) -> StakingV2 (0x0805) -> withdraw flash-arb chain (TAO >= 50,000, alpha_out >= 3.5M)",
        sarif_line_base=18700,
        exposure_divisor=120,
        params=(
            ParamSpec("v60_017_require_ema_metagraph_oracle", "bool_true", True, False, "V60_017_SPOT_ORACLE_FLASH_MANIPULATED"),
            ParamSpec("v60_017_enforce_cross_vm_reentrancy_lock", "bool_true", True, False, "V60_017_CROSS_VM_REENTRANCY_OPEN"),
            ParamSpec("v60_017_max_precompile_calls_per_tx", "int_max", 8, 64, "V60_017_PRECOMPILE_BATCH_UNBOUNDED", max_val=8),
            ParamSpec("v60_017_max_cross_vm_swap_slippage_bps", "int_max", 150, 3000, "V60_017_CROSS_VM_SLIPPAGE_UNBOUNDED", max_val=150),
            ParamSpec("v60_017_verify_post_withdraw_k_invariant", "bool_true", True, False, "V60_017_POST_WITHDRAW_K_UNCHECKED"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-018",
        suite_index=18,
        suite_key="suite_18_evm_subnet_to_neuron_precompile_takeover",
        domain="SUBTENSOR_EVM_CROSSVM_GRAPH",
        name="EvmSubnetPrecompileToNeuronPrecompileTakeoverChain",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "interproc-graph", "evm-0x0803", "evm-0x0804"),
        short_desc="Cross-VM SubnetPrecompile (0x0803) -> NeuronPrecompile (0x0804) takeover chain omits owner H160 origin proof, STATICCALL write block, >= 7200-block timelock, <= 256 weight cap, or chain_id==964.",
        full_desc="Detects cross-VM subnet governance-to-weights takeover chains invoking SubnetPrecompile (0x0803) hyperparam mutations followed by NeuronPrecompile (0x0804) weight writes without mapped owner H160 origin proofs, STATICCALL write rejection, >= 7,200-block hyperparam timelock, <= 256 neuron weight-array cap, or Mainnet chain-id 964 enforcement.",
        pallets_crossed=("evm_precompile_0x0803::subnet", "evm_precompile_0x0804::neuron", "pallet_subtensor::hyperparams"),
        cross_vm_boundary=True,
        entry_file="entrypoints/domain_i_evm_crossvm_entry.py",
        entry_fn="entry_evm_subnet_neuron_takeover_v60",
        router_file="routers/domain_i_evm_crossvm_router.py",
        router_fn="route_subnet_to_neuron_precompile_v60",
        guard_file="guards/domain_i_evm_crossvm_guards.py",
        guard_fn="guard_v60_018_evm_subnet_neuron",
        sink_file="sinks/domain_i_evm_crossvm_sinks.py",
        sink_fn="sink_subnet_to_neuron_precompile_v60",
        exposure_field="exposed_v60_018_evm_subnet_takeover_rao",
        finney_reason="CONCENTRATED_EVM_0X0803_TO_0X0804_TAKEOVER_CHAIN",
        finney_pred_id="V60_018",
        finney_desc="concentrated cross-VM Subnet (0x0803) -> Neuron (0x0804) takeover chain (top1 >= 6500 bps, active <= 16)",
        sarif_line_base=18800,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_018_require_owner_h160_origin_proof", "bool_true", True, False, "V60_018_OWNER_H160_ORIGIN_UNCHECKED"),
            ParamSpec("v60_018_reject_staticcall_state_writes", "bool_true", True, False, "V60_018_STATICCALL_WRITE_ALLOWED"),
            ParamSpec("v60_018_min_hyperparam_timelock_blocks", "int_min", 7200, 0, "V60_018_HYPERPARAM_TIMELOCK_COLLAPSED", min_val=7200),
            ParamSpec("v60_018_max_neuron_weight_array_len", "int_max", 256, 4096, "V60_018_NEURON_WEIGHT_ARRAY_DOS", max_val=256),
            ParamSpec("v60_018_require_mainnet_chain_id_964", "int_eq", 964, 945, "V60_018_CHAIN_ID_DOMAIN_DRIFT"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-019",
        suite_index=19,
        suite_key="suite_19_evm_edsr25519_malleability_withdraw",
        domain="SUBTENSOR_EVM_CROSSVM_GRAPH",
        name="EvmEdSr25519VerifyMalleabilityToCrossVmWithdrawChain",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-347",
        tags=("security", "external/cwe/cwe-347", "bittensor", "interproc-graph", "evm-0x0402", "evm-0x0403"),
        short_desc="Cross-VM Ed25519Verify (0x0402) / Sr25519Verify (0x0403) -> evm::withdraw chain permits malleable scalar >= L, > 4096 B msg DoS, missing EIP-155 chain_id==964, nonce replay, or wei dust.",
        full_desc="Detects cross-VM cryptographic signature malleability chains passing Ed25519Verify (0x0402) or Sr25519Verify (0x0403) precompile checks into evm::withdraw without canonical scalar < L enforcement, <= 4,096-byte message bounds, EIP-155 chain-id 964 domain separation, monotonic nonce deduplication, or exact 10^9 wei-to-rao divisibility.",
        pallets_crossed=("evm_precompile_0x0402_0x0403::ed_sr25519", "pallet_evm::eip155_replay_guard", "pallet_evm::withdraw"),
        cross_vm_boundary=True,
        entry_file="entrypoints/domain_i_evm_crossvm_entry.py",
        entry_fn="entry_evm_crypto_malleability_withdraw_v60",
        router_file="routers/domain_i_evm_crossvm_router.py",
        router_fn="route_edsr25519_to_withdraw_v60",
        guard_file="guards/domain_i_evm_crossvm_guards.py",
        guard_fn="guard_v60_019_evm_crypto_withdraw",
        sink_file="sinks/domain_i_evm_crossvm_sinks.py",
        sink_fn="sink_edsr25519_to_withdraw_v60",
        exposure_field="exposed_v60_019_evm_crypto_withdraw_rao",
        finney_reason="HIGH_TVL_TOP3_EVM_EDSR25519_MALLEABILITY_WITHDRAW_CHAIN",
        finney_pred_id="V60_019",
        finney_desc="high-TVL cross-VM Ed/Sr25519Verify (0x0402/0x0403) -> withdraw malleability chain (TAO >= 50,000, top3 >= 8500 bps)",
        sarif_line_base=18900,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_019_enforce_canonical_scalar_lt_l", "bool_true", True, False, "V60_019_MALLEABLE_SCALAR_ACCEPTED"),
            ParamSpec("v60_019_max_verify_message_bytes", "int_max", 4096, 262144, "V60_019_VERIFY_MSG_LENGTH_DOS", max_val=4096),
            ParamSpec("v60_019_eip155_replay_chain_id", "int_eq", 964, 0, "V60_019_EIP155_REPLAY_DOMAIN_MISSING"),
            ParamSpec("v60_019_enforce_monotonic_withdraw_nonce", "bool_true", True, False, "V60_019_WITHDRAW_NONCE_REPLAY_OPEN"),
            ParamSpec("v60_019_reject_non_1e9_wei_dust", "bool_true", True, False, "V60_019_WEI_DUST_TRUNCATION_LEAK"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-020",
        suite_index=20,
        suite_key="suite_20_evm_precompile_gas_stipend_amplification",
        domain="SUBTENSOR_EVM_CROSSVM_GRAPH",
        name="EvmPrecompileBatchGasStipendToMetagraphAmplificationChain",
        severity="HIGH",
        security_severity="9.0",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "interproc-graph", "evm-gas-grief", "metagraph-dos"),
        short_desc="Nested 0x0802/0x0804/0x0805 EVM precompile multicall chain omits gas-stipend cap, <= 256 metagraph page bound, <= 8 call depth, weight-to-gas metering, or OOG atomic rollback.",
        full_desc="Detects cross-VM Substrate block-weight exhaustion chains nesting MetagraphPrecompile (0x0802), NeuronPrecompile (0x0804), and StakingPrecompileV2 (0x0805) multicalls without bounded gas-stipend forwarding, <= 256 neuron page limits, <= 8 call-depth ceiling, Substrate weight-to-gas metering, or out-of-gas atomic state rollback.",
        pallets_crossed=("evm_precompile_0x0802::metagraph", "evm_precompile_0x0804::neuron", "evm_precompile_0x0805::staking_v2"),
        cross_vm_boundary=True,
        entry_file="entrypoints/domain_i_evm_crossvm_entry.py",
        entry_fn="entry_evm_gas_stipend_amplification_v60",
        router_file="routers/domain_i_evm_crossvm_router.py",
        router_fn="route_precompile_multicall_dos_v60",
        guard_file="guards/domain_i_evm_crossvm_guards.py",
        guard_fn="guard_v60_020_evm_gas_amplification",
        sink_file="sinks/domain_i_evm_crossvm_sinks.py",
        sink_fn="sink_precompile_multicall_dos_v60",
        exposure_field="exposed_v60_020_evm_gas_amp_rao",
        finney_reason="DEEP_ALPHA_IN_EVM_PRECOMPILE_GAS_AMPLIFICATION_CHAIN",
        finney_pred_id="V60_020",
        finney_desc="deep alpha_in cross-VM 0x0802/0x0804/0x0805 gas-stipend amplification chain (alpha_in >= 3.1M, top1 >= 4000 bps)",
        sarif_line_base=19000,
        exposure_divisor=130,
        params=(
            ParamSpec("v60_020_max_forwarded_gas_stipend", "int_max", 2_000_000, 30_000_000, "V60_020_GAS_STIPEND_UNBOUNDED", max_val=2_000_000),
            ParamSpec("v60_020_max_metagraph_page_neurons", "int_max", 256, 4096, "V60_020_METAGRAPH_READ_AMPLIFICATION", max_val=256),
            ParamSpec("v60_020_max_cross_vm_call_depth", "int_max", 8, 64, "V60_020_CROSS_VM_DEPTH_UNBOUNDED", max_val=8),
            ParamSpec("v60_020_enforce_substrate_weight_gas_meter", "bool_true", True, False, "V60_020_WEIGHT_GAS_METERING_DISABLED"),
            ParamSpec("v60_020_require_oog_atomic_rollback", "bool_true", True, False, "V60_020_OOG_PARTIAL_STATE_LEAK"),
        ),
    ),

    # =========================================================================
    # Domain J: Governance, Immunity, Crowdloan, Axon & SafeMode (021..025)
    # =========================================================================
    V60RuleSpec(
        rule_id="VS-V60-021",
        suite_index=21,
        suite_key="suite_21_freeze_window_dissolve_crowdloan_escrow",
        domain="GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH",
        name="AdminFreezeWindowBypassToDissolveNetworkEscrowChain",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "interproc-graph", "dissolve-network", "crowdloan"),
        short_desc="Cross-pallet admin_freeze_window -> dissolve_network -> pallet_crowdloan chain weakens >= 7200-block freeze, allows mutable beneficiary, non-pro-rata sweep, < 0.1 TAO floor, or unrefunded dissolve.",
        full_desc="Detects cross-pallet subnet dissolution and escrow-hijack chains chaining admin_freeze_window bypass, dissolve_network, and pallet_crowdloan beneficiary sweeps without a >= 7,200-block freeze window, immutable beneficiary lock, exact pro-rata 0-rao refund accounting, >= 100,000,000 rao contributor deposit floor, or full escrow refund pre-dissolve.",
        pallets_crossed=("pallet_subtensor::admin_freeze_window", "pallet_subtensor::dissolve_network", "pallet_crowdloan::escrow_refund"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_j_gov_lifecycle_entry.py",
        entry_fn="entry_freeze_dissolve_crowdloan_v60",
        router_file="routers/domain_j_gov_lifecycle_router.py",
        router_fn="route_freeze_to_dissolve_escrow_v60",
        guard_file="guards/domain_j_gov_lifecycle_guards.py",
        guard_fn="guard_v60_021_freeze_dissolve_escrow",
        sink_file="sinks/domain_j_gov_lifecycle_sinks.py",
        sink_fn="sink_freeze_to_dissolve_escrow_v60",
        exposure_field="exposed_v60_021_freeze_dissolve_rao",
        finney_reason="HIGH_TVL_FREEZE_WINDOW_DISSOLVE_CROWDLOAN_ESCROW_CHAIN",
        finney_pred_id="V60_021",
        finney_desc="high-TVL admin_freeze_window -> dissolve_network -> crowdloan escrow chain (TAO >= 55,000, active <= 13)",
        sarif_line_base=19100,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_021_min_admin_freeze_window_blocks", "int_min", 7200, 0, "V60_021_FREEZE_WINDOW_BYPASSED", min_val=7200),
            ParamSpec("v60_021_lock_crowdloan_beneficiary_immut", "bool_true", True, False, "V60_021_BENEFICIARY_MUTABLE_HIJACK"),
            ParamSpec("v60_021_enforce_prorata_zero_rao_refund", "bool_true", True, False, "V60_021_NON_PRORATA_ESCROW_SWEEP"),
            ParamSpec("v60_021_min_crowdloan_deposit_rao", "int_min", 100_000_000, 0, "V60_021_CROWDLOAN_DEPOSIT_FLOOR_ZERO", min_val=100_000_000),
            ParamSpec("v60_021_block_dissolve_with_open_escrow", "bool_true", True, False, "V60_021_UNREFUNDED_ESCROW_DISSOLVE"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-022",
        suite_index=22,
        suite_key="suite_22_pow_burned_register_immunity_squeeze",
        domain="GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH",
        name="PowBurnedRegisterSpamToImmunityEvictionSqueezeChain",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "interproc-graph", "burned-register", "immunity-prune"),
        short_desc="Cross-extrinsic pow_register + burned_register -> UID pruning chain weakens >= 0.1 TAO burn floor, allows > 3 regs/interval, < 5000-block immunity, skips difficulty adj, or violates lowest-score prune.",
        full_desc="Detects multi-extrinsic Sybil registration squeeze chains alternating pow_register and burned_register bursts to force premature pruning of honest neurons without a >= 100,000,000 rao (0.1 TAO) minimum burn floor, <= 3 registrations per adjustment interval, >= 5,000-block immunity protection, active burn-difficulty adjustment, or strictly-lowest non-immune prune ordering.",
        pallets_crossed=("pallet_subtensor::pow_register", "pallet_subtensor::burned_register", "pallet_subtensor::prune_uid"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_j_gov_lifecycle_entry.py",
        entry_fn="entry_pow_burned_immunity_squeeze_v60",
        router_file="routers/domain_j_gov_lifecycle_router.py",
        router_fn="route_reg_burst_to_prune_uid_v60",
        guard_file="guards/domain_j_gov_lifecycle_guards.py",
        guard_fn="guard_v60_022_reg_immunity_squeeze",
        sink_file="sinks/domain_j_gov_lifecycle_sinks.py",
        sink_fn="sink_reg_burst_to_prune_uid_v60",
        exposure_field="exposed_v60_022_reg_immunity_squeeze_rao",
        finney_reason="DEEP_ALPHA_IN_POW_BURNED_REG_IMMUNITY_SQUEEZE_CHAIN",
        finney_pred_id="V60_022",
        finney_desc="deep alpha_in pow_register + burned_register -> UID pruning squeeze chain (alpha_in >= 3.1M, TAO >= 19,000)",
        sarif_line_base=19200,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_022_min_recycle_burn_floor_rao", "int_min", 100_000_000, 0, "V60_022_RECYCLE_BURN_FLOOR_COLLAPSED", min_val=100_000_000),
            ParamSpec("v60_022_max_regs_per_adj_interval", "int_max", 3, 64, "V60_022_REG_RATE_LIMIT_UNBOUNDED", max_val=3),
            ParamSpec("v60_022_min_neuron_immunity_blocks", "int_min", 5000, 100, "V60_022_IMMUNITY_PERIOD_WEAKENED", min_val=5000),
            ParamSpec("v60_022_enforce_burn_difficulty_adj", "bool_true", True, False, "V60_022_DIFFICULTY_ADJ_DISABLED"),
            ParamSpec("v60_022_enforce_strict_lowest_prune_order", "bool_true", True, False, "V60_022_IMMUNE_UID_PREMATURE_EVICT"),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-023",
        suite_index=23,
        suite_key="suite_23_axon_prometheus_ssrf_epistula_replay",
        domain="GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH",
        name="AxonPrometheusSsrfToEpistulaDendriteReplayChain",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-918",
        tags=("security", "external/cwe/cwe-918", "bittensor", "interproc-graph", "axon-ssrf", "epistula-replay"),
        short_desc="Cross-layer serve_axon / serve_prometheus -> Epistula v2 / Dendrite RPC chain accepts non-global SSRF IPs, port < 1024, > 8000 ms drift, missing Epistula sig/nonce dedup, or > 4 MiB stream.",
        full_desc="Detects cross-layer endpoint-to-RPC compromise chains registering non-global/RFC1918/metadata/CGNAT/IPv4-mapped IPv6 addresses via serve_axon or serve_prometheus and piping responses into Epistula v2 / Dendrite handlers without pure-stdlib global IP validation, port >= 1024 enforcement, <= 8,000 ms timestamp drift, Epistula signature + UUID nonce deduplication, or <= 4 MiB streaming bounds.",
        pallets_crossed=("pallet_subtensor::serve_axon", "pallet_subtensor::serve_prometheus", "dendrite_epistula::rpc_dispatch"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_j_gov_lifecycle_entry.py",
        entry_fn="entry_axon_prometheus_epistula_chain_v60",
        router_file="routers/domain_j_gov_lifecycle_router.py",
        router_fn="route_axon_ssrf_to_epistula_v60",
        guard_file="guards/domain_j_gov_lifecycle_guards.py",
        guard_fn="guard_v60_023_axon_epistula_chain",
        sink_file="sinks/domain_j_gov_lifecycle_sinks.py",
        sink_fn="sink_axon_ssrf_to_epistula_v60",
        exposure_field="exposed_v60_023_axon_epistula_rao",
        finney_reason="SMALL_COMMITTEE_AXON_PROMETHEUS_SSRF_EPISTULA_CHAIN",
        finney_pred_id="V60_023",
        finney_desc="small-committee serve_axon/serve_prometheus SSRF -> Epistula v2 replay chain (active <= 10, top3 >= 8700 bps)",
        sarif_line_base=19300,
        exposure_divisor=125,
        params=(
            ParamSpec("v60_023_require_global_non_ssrf_ip", "bool_true", True, False, "V60_023_SSRF_PRIVATE_METADATA_IP_ALLOWED"),
            ParamSpec("v60_023_min_unprivileged_endpoint_port", "int_range", 1024, 80, "V60_023_PRIVILEGED_PORT_ALLOWED", min_val=1024, max_val=65535),
            ParamSpec("v60_023_max_epistula_drift_ms", "int_max", 8000, 120000, "V60_023_EPISTULA_DRIFT_UNBOUNDED", max_val=8000),
            ParamSpec("v60_023_require_epistula_sig_and_nonce", "bool_true", True, False, "V60_023_EPISTULA_SIG_NONCE_BYPASSED"),
            ParamSpec("v60_023_max_dendrite_stream_bytes", "int_max", 4_194_304, 67_108_864, "V60_023_STREAM_PAYLOAD_DOS", max_val=4_194_304),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-024",
        suite_index=24,
        suite_key="suite_24_safemode_txpause_drand_backlog_withhold",
        domain="GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH",
        name="SafeModeTxPauseToDrandBacklogWithholdingChain",
        severity="HIGH",
        security_severity="8.9",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "interproc-graph", "safe-mode", "drand-backlog"),
        short_desc="Cross-pallet pallet_safe_mode / pallet_tx_pause -> pallet_drand -> CRv3 reveal chain blocks reveal allowlist, exceeds 720-block pause, > 64 backlog depth, skips gap stall check, or drops slashing.",
        full_desc="Detects cross-pallet liveness-withholding chains weaponizing pallet_safe_mode or pallet_tx_pause to stall pallet_drand timelocked reveal queues and selectively withhold CRv3 reveals without a reveal-extrinsic pause allowlist, <= 720-block pause ceiling, <= 64 Drand backlog depth cap, missing-round gap detection, or [500..2500] bps withholding slashing.",
        pallets_crossed=("pallet_safe_mode::enter_pause", "pallet_drand::timelock_queue", "pallet_subtensor::reveal_weights"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_j_gov_lifecycle_entry.py",
        entry_fn="entry_safemode_drand_withhold_v60",
        router_file="routers/domain_j_gov_lifecycle_router.py",
        router_fn="route_safemode_to_drand_queue_v60",
        guard_file="guards/domain_j_gov_lifecycle_guards.py",
        guard_fn="guard_v60_024_safemode_drand",
        sink_file="sinks/domain_j_gov_lifecycle_sinks.py",
        sink_fn="sink_safemode_to_drand_queue_v60",
        exposure_field="exposed_v60_024_safemode_drand_rao",
        finney_reason="SMALL_COMMITTEE_SAFEMODE_TXPAUSE_DRAND_WITHHOLD_CHAIN",
        finney_pred_id="V60_024",
        finney_desc="small-committee SafeMode/TxPause -> Drand queue withholding chain (active <= 10, TAO >= 19,000)",
        sarif_line_base=19400,
        exposure_divisor=130,
        params=(
            ParamSpec("v60_024_allowlist_crv3_reveals_in_pause", "bool_true", True, False, "V60_024_REVEAL_ALLOWLIST_BLOCKED"),
            ParamSpec("v60_024_max_safemode_pause_blocks", "int_max", 720, 14400, "V60_024_SAFEMODE_PAUSE_UNBOUNDED", max_val=720),
            ParamSpec("v60_024_max_drand_backlog_depth", "int_max", 64, 2048, "V60_024_DRAND_BACKLOG_STARVATION", max_val=64),
            ParamSpec("v60_024_detect_drand_round_gap_stall", "bool_true", True, False, "V60_024_DRAND_ROUND_GAP_IGNORED"),
            ParamSpec("v60_024_unrevealed_withhold_slash_bps", "int_range", 1000, 0, "V60_024_WITHHOLD_SLASH_DISABLED", min_val=500, max_val=2500),
        ),
    ),
    V60RuleSpec(
        rule_id="VS-V60-025",
        suite_index=25,
        suite_key="suite_25_senate_veto_ownercut_startcall_hijack",
        domain="GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH",
        name="SenateVetoBypassToOwnerCutAndStartCallHijackChain",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "interproc-graph", "senate-veto", "owner-cut"),
        short_desc="Cross-pallet Senate fast-track -> SubnetOwnerCut hike -> start_call chain omits >= 6667 bps quorum, Triumvirate veto cosign, <= 1800 bps owner cut, >= 1440-block review, or tempo-boundary sync.",
        full_desc="Detects cross-pallet governance-capture chains combining Senate proposal fast-tracking, SubnetOwnerCut fee hikes, and start_call activation without >= 6667 bps supermajority quorum, Triumvirate emergency veto cosign, <= 1800 bps owner-cut ceiling, >= 1,440-block review timelock, or tempo-boundary emission synchronization.",
        pallets_crossed=("pallet_senate::fast_track", "pallet_subtensor::set_subnet_owner_cut", "pallet_subtensor::start_call"),
        cross_vm_boundary=False,
        entry_file="entrypoints/domain_j_gov_lifecycle_entry.py",
        entry_fn="entry_senate_veto_ownercut_hijack_v60",
        router_file="routers/domain_j_gov_lifecycle_router.py",
        router_fn="route_senate_to_ownercut_startcall_v60",
        guard_file="guards/domain_j_gov_lifecycle_guards.py",
        guard_fn="guard_v60_025_senate_ownercut",
        sink_file="sinks/domain_j_gov_lifecycle_sinks.py",
        sink_fn="sink_senate_to_ownercut_startcall_v60",
        exposure_field="exposed_v60_025_senate_ownercut_rao",
        finney_reason="NONSTANDARD_TEMPO_OR_SUPERMAJORITY_SENATE_OWNERCUT_CHAIN",
        finney_pred_id="V60_025",
        finney_desc="non-standard tempo or supermajority Senate -> SubnetOwnerCut -> start_call hijack chain (tempo != 360 or top1 >= 7000 bps)",
        sarif_line_base=19500,
        exposure_divisor=120,
        params=(
            ParamSpec("v60_025_min_senate_quorum_bps", "int_range", 6667, 2500, "V60_025_SENATE_QUORUM_SPOOFED", min_val=6667, max_val=10000),
            ParamSpec("v60_025_require_triumvirate_veto_cosign", "bool_true", True, False, "V60_025_TRIUMVIRATE_VETO_BYPASSED"),
            ParamSpec("v60_025_max_subnet_owner_cut_bps", "int_max", 1800, 6000, "V60_025_OWNER_CUT_CEILING_BREACHED", max_val=1800),
            ParamSpec("v60_025_min_proposal_review_blocks", "int_min", 1440, 0, "V60_025_REVIEW_TIMELOCK_COLLAPSED", min_val=1440),
            ParamSpec("v60_025_sync_ownercut_at_tempo_boundary", "bool_true", True, False, "V60_025_MID_TEMPO_OWNERCUT_SKIM"),
        ),
    ),
)

V60_RULE_BY_ID = {spec.rule_id: spec for spec in V60_RULE_SPECS}
V60_RULE_BY_SINK_FN = {spec.sink_fn: spec for spec in V60_RULE_SPECS}
V60_RULE_BY_GUARD_FN = {spec.guard_fn: spec for spec in V60_RULE_SPECS}

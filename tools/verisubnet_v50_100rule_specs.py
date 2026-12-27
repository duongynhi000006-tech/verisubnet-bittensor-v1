#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V5.0 -- Declarative Specification Registry for 23 Orthogonal Bittensor Subtensor
Security & Economic Invariant Rules (VS-V50-001 .. VS-V50-023: 77 -> 100 Rules Century Milestone).

Domains:
  A. Dynamic TAO (dTAO) & Alpha-Pool Accounting Invariants (VS-V50-001 .. VS-V50-005)
  B. Yuma Consensus v2/v3, Bond Mechanics & Validator Economics (VS-V50-006 .. VS-V50-010)
  C. Commit-Reveal (CRv2/CRv3/Timelocked) & Drand Queue Hardening (VS-V50-011 .. VS-V50-014)
  D. Subtensor Frontier EVM Precompiles & Cross-VM Bridges (VS-V50-015 .. VS-V50-019)
  E. Subtensor Extrinsics, Coldkey/Proxy Lifecycle & Subnet Governance (VS-V50-020 .. VS-V50-023)

100% Pure Python 3.10+ standard library, zero third-party PyPI packages, zero socket/DNS,
zero ast.Assert, zero bare except, exact integer rao/bps invariants.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from dataclasses import dataclass
from typing import Any, Mapping, Tuple

RAO_PER_TAO = 1_000_000_000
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
class V50RuleSpec:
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
    fixture_filename: str
    fixture_fn_name: str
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


def evaluate_finney_predicate(pred_id: str, sub: Mapping[str, Any]) -> bool:
    tao_rao = int(sub["subnet_tao_pool_rao"])
    ain_rao = int(sub["subnet_alpha_in_rao"])
    aout_rao = int(sub["subnet_alpha_out_rao"])
    ratio_bps = (aout_rao * BPS_DENOMINATOR) // max(1, ain_rao)
    act = int(sub["active_neurons"])
    tempo = int(sub["tempo_blocks"])
    t1 = _top1_bps(sub)
    t3 = _top3_bps(sub)

    if pred_id == "V50_001":
        return tao_rao >= 45_000 * RAO_PER_TAO and ratio_bps >= 14_000
    if pred_id == "V50_002":
        return tao_rao >= 45_000 * RAO_PER_TAO and aout_rao >= 3_600_000 * RAO_PER_TAO
    if pred_id == "V50_003":
        return tao_rao >= 50_000 * RAO_PER_TAO and t1 >= 4_500
    if pred_id == "V50_004":
        return tao_rao >= 25_000 * RAO_PER_TAO and t3 >= 8_700
    if pred_id == "V50_005":
        return tao_rao >= 50_000 * RAO_PER_TAO and aout_rao >= 3_800_000 * RAO_PER_TAO
    if pred_id == "V50_006":
        return t1 >= 5_300 and act <= 16
    if pred_id == "V50_007":
        return t1 >= 6_500 and act <= 16
    if pred_id == "V50_008":
        return tao_rao >= 30_000 * RAO_PER_TAO and act <= 11
    if pred_id == "V50_009":
        return t3 >= 8_900 and act <= 16
    if pred_id == "V50_010":
        return t1 >= 4_900 and tao_rao >= 30_000 * RAO_PER_TAO
    if pred_id == "V50_011":
        return tao_rao >= 33_000 * RAO_PER_TAO and act <= 12
    if pred_id == "V50_012":
        return tao_rao >= 20_000 * RAO_PER_TAO and t1 >= 5_000 and act <= 16
    if pred_id == "V50_013":
        return tao_rao >= 45_000 * RAO_PER_TAO and t3 >= 8_500
    if pred_id == "V50_014":
        return act <= 9 and t3 >= 8_700
    if pred_id == "V50_015":
        return tao_rao >= 50_000 * RAO_PER_TAO and aout_rao >= 3_500_000 * RAO_PER_TAO
    if pred_id == "V50_016":
        return act <= 10 and tao_rao >= 20_000 * RAO_PER_TAO
    if pred_id == "V50_017":
        return ain_rao >= 3_200_000 * RAO_PER_TAO and t1 >= 4_400
    if pred_id == "V50_018":
        return t1 >= 7_000 and act <= 16
    if pred_id == "V50_019":
        return tao_rao >= 50_000 * RAO_PER_TAO and act <= 13
    if pred_id == "V50_020":
        return tao_rao >= 54_000 * RAO_PER_TAO and t3 >= 7_700
    if pred_id == "V50_021":
        return ain_rao >= 3_100_000 * RAO_PER_TAO and tao_rao >= 15_000 * RAO_PER_TAO
    if pred_id == "V50_022":
        return tao_rao >= 33_000 * RAO_PER_TAO and t1 >= 5_000
    if pred_id == "V50_023":
        return (tempo != 360) or (t1 >= 7_500)
    return False


V50_RULE_SPECS: Tuple[V50RuleSpec, ...] = (
    # =========================================================================
    # Domain A: Dynamic TAO (dTAO) & Alpha-Pool Accounting Invariants (001..005)
    # =========================================================================
    V50RuleSpec(
        rule_id="VS-V50-001",
        suite_index=1,
        suite_key="suite_01_alpha_recycle_ratio",
        domain="dTAO_ALPHA_POOL",
        name="AlphaPoolReserveRatioDesyncAndUncappedRecycleArbitrage",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "recycle-alpha", "dtao-reserve"),
        short_desc="recycle_alpha omits caller sig, <= 15000 bps overhang gate, <= 300 bps recycle shock cap, >= 500 TAO depth floor, or exact reserve conservation.",
        full_desc="Detects Bittensor pallet_subtensor::recycle_alpha handlers vulnerable to unauthenticated reserve burns, alpha_out/alpha_in overhang desync above 15000 bps, single-tx > 300 bps recycle arbitrage shocks, shallow < 500 TAO reserve collapse, or non-zero rao accounting drift.",
        fixture_filename="v50_01_alpha_recycle_ratio_guard.py",
        fixture_fn_name="execute_alpha_recycle_ratio_v50",
        exposure_field="exposed_alpha_recycle_ratio_rao",
        finney_reason="HIGH_TVL_OVERHANG_RECYCLE_ALPHA_RESERVE_DESYNC_TARGET",
        finney_pred_id="V50_001",
        finney_desc="high-TVL overhang recycle_alpha reserve-ratio target (TAO >= 45,000, alpha_out/alpha_in >= 1.40x)",
        sarif_line_base=14100,
        exposure_divisor=125,
        params=(
            ParamSpec("v50_require_recycle_alpha_origin_sig", "bool_true", True, False, "V50_RECYCLE_ORIGIN_SIG_DISABLED"),
            ParamSpec("v50_max_alpha_overhang_ratio_bps", "int_max", 15000, 95000, "V50_RECYCLE_OVERHANG_RATIO_UNBOUNDED", max_val=15000),
            ParamSpec("v50_max_single_recycle_shock_bps", "int_max", 300, 4500, "V50_RECYCLE_SHOCK_CAP_UNBOUNDED", max_val=300),
            ParamSpec("v50_min_post_recycle_pool_tao_rao", "int_min", 500_000_000_000, 0, "V50_RECYCLE_POOL_DEPTH_FLOOR_COLLAPSED", min_val=500_000_000_000),
            ParamSpec("v50_enforce_recycle_zero_rao_drift", "bool_true", True, False, "V50_RECYCLE_CONSERVATION_DISABLED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-002",
        suite_index=2,
        suite_key="suite_02_stake_dust_split_fee",
        domain="dTAO_ALPHA_POOL",
        name="StakeLimitDustSplittingFeeBypassAndMinFloorCollapse",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "add-stake-limit", "dust-splitting"),
        short_desc="add_stake_limit / remove_stake_limit allows dust-splitting fee bypass, < 0.001 TAO floor, > 5 ops/block, zero swap fee, or partial fills.",
        full_desc="Detects Bittensor add_stake_limit and remove_stake_limit routers vulnerable to integer-floor zero-fee dust splitting below 1,000,000 rao (0.001 TAO), unbounded per-block micro-order spam (> 5/block), collapsed swap-fee floors (< 5 bps), downward fee rounding, or allow_partial sandwiching.",
        fixture_filename="v50_02_stake_dust_split_fee_guard.py",
        fixture_fn_name="execute_stake_dust_split_v50",
        exposure_field="exposed_stake_dust_split_rao",
        finney_reason="DEEP_ALPHA_OUT_STAKE_DUST_SPLITTING_FEE_BYPASS_TARGET",
        finney_pred_id="V50_002",
        finney_desc="deep alpha_out stake dust-splitting fee-bypass target (TAO >= 45,000, alpha_out >= 3.6M)",
        sarif_line_base=14200,
        exposure_divisor=130,
        params=(
            ParamSpec("v50_min_stake_limit_dust_floor_rao", "int_min", 1_000_000, 10, "V50_STAKE_DUST_FLOOR_COLLAPSED", min_val=1_000_000),
            ParamSpec("v50_max_stake_splits_per_block", "int_max", 5, 200, "V50_STAKE_SPLITS_PER_BLOCK_UNBOUNDED", max_val=5),
            ParamSpec("v50_min_protocol_swap_fee_bps", "int_range", 5, 0, "V50_STAKE_SWAP_FEE_FLOOR_COLLAPSED", min_val=5, max_val=100),
            ParamSpec("v50_enforce_ceil_fee_rounding_rao", "bool_true", True, False, "V50_STAKE_FEE_CEIL_ROUNDING_DISABLED"),
            ParamSpec("v50_allow_partial_dust_limit_fill", "bool_false", False, True, "V50_STAKE_PARTIAL_FILL_ENABLED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-003",
        suite_index=3,
        suite_key="suite_03_move_stake_conservation",
        domain="dTAO_ALPHA_POOL",
        name="MoveStakeCrossHotkeyPoolConservationAndLimitPriceBypass",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "move-stake", "dtao-amm"),
        short_desc="move_stake omits coldkey auth, <= 200 bps slippage cap, >= 0.1 TAO floor, dual-pool k-conservation, or >= 50-block cooldown.",
        full_desc="Detects Bittensor pallet_subtensor::move_stake cross-hotkey and cross-netuid migration handlers vulnerable to unauthorized origin transfers, unbounded AMM slippage (> 200 bps), sub-0.1 TAO dust griefing, violated dual-pool constant-product conservation, or rapid arbitrage looping.",
        fixture_filename="v50_03_move_stake_conservation_guard.py",
        fixture_fn_name="execute_move_stake_v50",
        exposure_field="exposed_move_stake_rao",
        finney_reason="CONCENTRATED_DEEP_POOL_MOVE_STAKE_MIGRATION_TARGET",
        finney_pred_id="V50_003",
        finney_desc="concentrated deep-pool move_stake migration target (TAO >= 50,000, top1 >= 4500 bps)",
        sarif_line_base=14300,
        exposure_divisor=125,
        params=(
            ParamSpec("v50_require_move_stake_coldkey_auth", "bool_true", True, False, "V50_MOVE_STAKE_COLDKEY_AUTH_DISABLED"),
            ParamSpec("v50_max_move_stake_slippage_bps", "int_max", 200, 4000, "V50_MOVE_STAKE_SLIPPAGE_UNBOUNDED", max_val=200),
            ParamSpec("v50_min_move_stake_amount_rao", "int_min", 100_000_000, 0, "V50_MOVE_STAKE_MIN_AMOUNT_COLLAPSED", min_val=100_000_000),
            ParamSpec("v50_enforce_move_stake_dual_pool_k", "bool_true", True, False, "V50_MOVE_STAKE_DUAL_POOL_K_DISABLED"),
            ParamSpec("v50_min_move_stake_cooldown_blocks", "int_range", 50, 0, "V50_MOVE_STAKE_COOLDOWN_COLLAPSED", min_val=50, max_val=720),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-004",
        suite_index=4,
        suite_key="suite_04_swap_stake_limit_quote",
        domain="dTAO_ALPHA_POOL",
        name="SwapStakeLimitDualPoolStaleQuoteAndPartialFillSandwich",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "swap-stake-limit", "mev-sandwich"),
        short_desc="swap_stake_limit accepts > 3-block stale quotes, allow_partial fills, > 150 bps dual-pool slippage, < 0.1 TAO output, or non-atomic reverts.",
        full_desc="Detects Bittensor pallet_subtensor::swap_stake_limit dual-pool Alpha-to-Alpha swap handlers vulnerable to stale quote execution (> 3 blocks), partial-fill sandwich extraction, excessive dual-pool price impact (> 150 bps), collapsed minimum output floors, or half-executed pool mutations.",
        fixture_filename="v50_04_swap_stake_limit_quote_guard.py",
        fixture_fn_name="execute_swap_stake_limit_v50",
        exposure_field="exposed_swap_stake_limit_rao",
        finney_reason="SUPERMAJORITY_LIQUID_SWAP_STAKE_LIMIT_SANDWICH_TARGET",
        finney_pred_id="V50_004",
        finney_desc="high-top3 liquid swap_stake_limit sandwich target (TAO >= 25,000, top3 >= 8700 bps)",
        sarif_line_base=14400,
        exposure_divisor=135,
        params=(
            ParamSpec("v50_max_swap_limit_quote_age_blocks", "int_max", 3, 120, "V50_SWAP_LIMIT_STALE_QUOTE_UNBOUNDED", max_val=3),
            ParamSpec("v50_allow_partial_swap_limit_fill", "bool_false", False, True, "V50_SWAP_LIMIT_PARTIAL_FILL_ENABLED"),
            ParamSpec("v50_max_dual_pool_swap_slippage_bps", "int_max", 150, 3500, "V50_SWAP_LIMIT_SLIPPAGE_UNBOUNDED", max_val=150),
            ParamSpec("v50_min_swap_limit_output_rao", "int_min", 100_000_000, 0, "V50_SWAP_LIMIT_OUTPUT_FLOOR_COLLAPSED", min_val=100_000_000),
            ParamSpec("v50_enforce_swap_limit_atomic_revert", "bool_true", True, False, "V50_SWAP_LIMIT_ATOMIC_REVERT_DISABLED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-005",
        suite_index=5,
        suite_key="suite_05_dtao_root_tao_weight_tau",
        domain="dTAO_ALPHA_POOL",
        name="DtaoRootTaoWeightTauDecayCliffAndEmissionSkew",
        severity="HIGH",
        security_severity="8.9",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "tao-weight", "root-alpha-emission"),
        short_desc="TaoWeight root-vs-alpha parameter omits Senate sig, <= 100 bps step delta, [500..2500] bps bounds, or >= 7200-block update cooldown.",
        full_desc="Detects Bittensor pallet_subtensor::TaoWeight global root-vs-alpha weighting controllers vulnerable to unauthorized governance changes, abrupt emission cliff shocks (> 100 bps per update), out-of-range weight floors/ceilings outside [500..2500] bps, or rapid sub-day retuning.",
        fixture_filename="v50_05_dtao_root_tao_weight_guard.py",
        fixture_fn_name="update_dtao_root_tao_weight_v50",
        exposure_field="exposed_tao_weight_cliff_rao",
        finney_reason="DEEP_POOL_TAO_WEIGHT_ROOT_ALPHA_EMISSION_CLIFF_TARGET",
        finney_pred_id="V50_005",
        finney_desc="deep-pool TaoWeight root-vs-alpha emission cliff target (TAO >= 50,000, alpha_out >= 3.8M)",
        sarif_line_base=14500,
        exposure_divisor=140,
        params=(
            ParamSpec("v50_require_tao_weight_senate_sig", "bool_true", True, False, "V50_TAO_WEIGHT_SENATE_SIG_DISABLED"),
            ParamSpec("v50_max_tao_weight_step_delta_bps", "int_max", 100, 2500, "V50_TAO_WEIGHT_STEP_DELTA_UNBOUNDED", max_val=100),
            ParamSpec("v50_min_tao_weight_floor_bps", "int_range", 500, 0, "V50_TAO_WEIGHT_FLOOR_COLLAPSED", min_val=500, max_val=2500),
            ParamSpec("v50_max_tao_weight_ceiling_bps", "int_range", 2500, 9000, "V50_TAO_WEIGHT_CEILING_UNBOUNDED", min_val=500, max_val=2500),
            ParamSpec("v50_min_tao_weight_cooldown_blocks", "int_min", 7200, 0, "V50_TAO_WEIGHT_COOLDOWN_COLLAPSED", min_val=7200),
        ),
    ),
    # =========================================================================
    # Domain B: Yuma Consensus v2/v3, Bond Mechanics & Validator Economics (006..010)
    # =========================================================================
    V50RuleSpec(
        rule_id="VS-V50-006",
        suite_index=6,
        suite_key="suite_06_yuma_bonds_penalty_alpha",
        domain="YUMA_CONSENSUS",
        name="YumaBondsPenaltyAndLiquidAlphaBoundsSniping",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "yuma-consensus", "bonds-penalty"),
        short_desc="Yuma BondsPenalty & AlphaValues omit bond penalty activation, >= 32768 u16 penalty floor, [6554..58982] liquid-alpha bounds, or alpha_low < alpha_high.",
        full_desc="Detects Bittensor Yuma Consensus BondsPenalty and Liquid-Alpha (alpha_low, alpha_high) handlers vulnerable to out-of-consensus bond-retention sniping, inverted or unbounded u16 liquid-alpha ranges, or disabled penalty decay against colluding validators.",
        fixture_filename="v50_06_yuma_bonds_penalty_alpha_guard.py",
        fixture_fn_name="configure_yuma_bonds_penalty_v50",
        exposure_field="exposed_yuma_bonds_penalty_rao",
        finney_reason="CONCENTRATED_THIN_SET_YUMA_BONDS_PENALTY_SNIPING_TARGET",
        finney_pred_id="V50_006",
        finney_desc="concentrated thin-set Yuma bonds_penalty sniping target (top1 >= 5300 bps, active <= 16)",
        sarif_line_base=14600,
        exposure_divisor=125,
        params=(
            ParamSpec("v50_enforce_yuma_bonds_penalty_on", "bool_true", True, False, "V50_YUMA_BONDS_PENALTY_DISABLED"),
            ParamSpec("v50_min_yuma_bonds_penalty_u16", "int_range", 32768, 0, "V50_YUMA_BONDS_PENALTY_FLOOR_COLLAPSED", min_val=32768, max_val=65535),
            ParamSpec("v50_min_liquid_alpha_low_u16", "int_range", 6554, 0, "V50_LIQUID_ALPHA_LOW_FLOOR_COLLAPSED", min_val=6554, max_val=32767),
            ParamSpec("v50_max_liquid_alpha_high_u16", "int_range", 58982, 65535, "V50_LIQUID_ALPHA_HIGH_CAP_UNBOUNDED", min_val=32768, max_val=58982),
            ParamSpec("v50_enforce_alpha_low_lt_high_order", "bool_true", True, False, "V50_LIQUID_ALPHA_ORDER_CHECK_DISABLED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-007",
        suite_index=7,
        suite_key="suite_07_min_max_weights_monopoly",
        domain="YUMA_CONSENSUS",
        name="MinAllowedWeightsAndMaxWeightsLimitMonopolyBypass",
        severity="HIGH",
        security_severity="8.8",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "min-allowed-weights", "max-weights-limit"),
        short_desc="set_min_allowed_weights / set_max_weights_limit permits single-miner monopoly (< 4 min weights, > 32768 u16 max weight, or missing owner auth/cooldown).",
        full_desc="Detects Bittensor subnet weight-bound controllers allowing a validator to direct 100% weight to a single miner (min_allowed_weights < 4 or max_weights_limit > 32768 u16), skipping subnet owner authentication, bypassing >= 360-block cooldowns, or disabling diversity floors.",
        fixture_filename="v50_07_min_max_weights_monopoly_guard.py",
        fixture_fn_name="configure_weight_limits_v50",
        exposure_field="exposed_weight_monopoly_rao",
        finney_reason="ULTRA_TOP1_THIN_SET_WEIGHT_LIMIT_MONOPOLY_TARGET",
        finney_pred_id="V50_007",
        finney_desc="ultra-concentrated weight-limit monopoly target (top1 >= 6500 bps, active <= 16)",
        sarif_line_base=14700,
        exposure_divisor=140,
        params=(
            ParamSpec("v50_require_weight_bounds_owner_sig", "bool_true", True, False, "V50_WEIGHT_BOUNDS_OWNER_SIG_DISABLED"),
            ParamSpec("v50_min_allowed_weights_floor", "int_range", 4, 1, "V50_MIN_ALLOWED_WEIGHTS_COLLAPSED", min_val=4, max_val=64),
            ParamSpec("v50_max_weights_limit_u16_cap", "int_range", 32768, 65535, "V50_MAX_WEIGHTS_LIMIT_MONOPOLY_CAP", min_val=4096, max_val=32768),
            ParamSpec("v50_min_weight_bounds_cooldown_blks", "int_min", 360, 0, "V50_WEIGHT_BOUNDS_COOLDOWN_COLLAPSED", min_val=360),
            ParamSpec("v50_enforce_weight_diversity_floor", "bool_true", True, False, "V50_WEIGHT_DIVERSITY_FLOOR_DISABLED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-008",
        suite_index=8,
        suite_key="suite_08_yuma_bond_reset_upgrade",
        domain="YUMA_CONSENSUS",
        name="YumaEmaBondResetAndUncappedBondRateRampHijack",
        severity="HIGH",
        security_severity="8.7",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "bonds-reset", "yuma3"),
        short_desc="BondsResetOn / Yuma3On transition omits governance sig, >= 7200-block notice, <= 1000 bps bond ramp cap, conservation check, or >= 14400-block upgrade cooldown.",
        full_desc="Detects Bittensor Yuma Consensus v2->v3 and BondsResetOn transition handlers vulnerable to unannounced bond wipes wiping honest validator history, uncapped bond EMA ramp rates (> 1000 bps), bond mass loss across upgrades, or repeated consensus-mode thrashing.",
        fixture_filename="v50_08_yuma_bond_reset_upgrade_guard.py",
        fixture_fn_name="execute_yuma_bond_reset_v50",
        exposure_field="exposed_yuma_bond_reset_rao",
        finney_reason="HIGH_TVL_THIN_VALIDATOR_YUMA_BOND_RESET_TARGET",
        finney_pred_id="V50_008",
        finney_desc="high-TVL small-validator Yuma bond-reset target (TAO >= 30,000, active <= 11)",
        sarif_line_base=14800,
        exposure_divisor=135,
        params=(
            ParamSpec("v50_require_bonds_reset_gov_sig", "bool_true", True, False, "V50_BONDS_RESET_GOV_SIG_DISABLED"),
            ParamSpec("v50_min_bonds_reset_notice_blocks", "int_min", 7200, 0, "V50_BONDS_RESET_NOTICE_COLLAPSED", min_val=7200),
            ParamSpec("v50_max_bond_ema_ramp_rate_bps", "int_max", 1000, 9000, "V50_BOND_EMA_RAMP_UNBOUNDED", max_val=1000),
            ParamSpec("v50_enforce_yuma_bond_conservation", "bool_true", True, False, "V50_YUMA_BOND_CONSERVATION_DISABLED"),
            ParamSpec("v50_min_yuma_upgrade_cooldown_blks", "int_min", 14400, 0, "V50_YUMA_UPGRADE_COOLDOWN_COLLAPSED", min_val=14400),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-009",
        suite_index=9,
        suite_key="suite_09_dividend_u16_normalization",
        domain="YUMA_CONSENSUS",
        name="ValidatorDividendsU16NormalizationZeroDenomSiphon",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "dividends", "u16-normalization"),
        short_desc="Yuma validator dividend normalization omits zero-denominator guard, exact u16==65535 sum, 0-rao dust drift cap, >= 100 TAO stake floor, or pro-rata check.",
        full_desc="Detects Bittensor Yuma Consensus validator dividend distribution pipelines vulnerable to zero-denominator division panics, unnormalized u16 dividend sums (<> 65535), non-zero fixed-point truncation siphon (> 0 rao drift), dust-stake dividend farming, or broken pro-rata conservation.",
        fixture_filename="v50_09_dividend_u16_norm_guard.py",
        fixture_fn_name="distribute_validator_dividends_v50",
        exposure_field="exposed_dividend_norm_rao",
        finney_reason="SUPERMAJORITY_THIN_SET_DIVIDEND_NORM_SIPHON_TARGET",
        finney_pred_id="V50_009",
        finney_desc="supermajority thin-set dividend normalization siphon target (top3 >= 8900 bps, active <= 16)",
        sarif_line_base=14900,
        exposure_divisor=130,
        params=(
            ParamSpec("v50_enforce_nonzero_dividend_denom", "bool_true", True, False, "V50_DIVIDEND_ZERO_DENOM_GUARD_DISABLED"),
            ParamSpec("v50_enforce_exact_u16_div_sum_65535", "bool_true", True, False, "V50_DIVIDEND_U16_SUM_CHECK_DISABLED"),
            ParamSpec("v50_max_dividend_trunc_drift_rao", "int_eq", 0, 50_000_000, "V50_DIVIDEND_TRUNCATION_DRIFT_ALLOWED"),
            ParamSpec("v50_min_validator_div_stake_rao", "int_min", 100_000_000_000, 0, "V50_DIVIDEND_STAKE_FLOOR_COLLAPSED", min_val=100_000_000_000),
            ParamSpec("v50_enforce_div_pro_rata_exact", "bool_true", True, False, "V50_DIVIDEND_PRO_RATA_DISABLED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-010",
        suite_index=10,
        suite_key="suite_10_childkey_dag_cycle_take",
        domain="YUMA_CONSENSUS",
        name="ChildkeyDelegationGraphCycleAndCompoundedTakeOverflow",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-269",
        tags=("security", "external/cwe/cwe-269", "bittensor", "set-children", "childkey-cycle"),
        short_desc="set_children permits multi-hop delegation cycles, > 2 hop depth, > 5 children/parent, > 1800 bps compounded take, or < 7200-block pending activation.",
        full_desc="Detects Bittensor pallet_subtensor::set_children childkey delegation graph handlers vulnerable to A->B->A cyclic stake amplification, deep delegation chains (> 2 hops), fan-out DoS (> 5 children), compounded parent+child take overflow (> 1800 bps), or instant activation bypassing cooldown.",
        fixture_filename="v50_10_childkey_dag_cycle_guard.py",
        fixture_fn_name="set_childkey_delegation_v50",
        exposure_field="exposed_childkey_cycle_rao",
        finney_reason="CONCENTRATED_HIGH_TVL_CHILDKEY_CYCLE_TAKE_TARGET",
        finney_pred_id="V50_010",
        finney_desc="concentrated high-TVL childkey cycle & compounded take target (TAO >= 30,000, top1 >= 4900 bps)",
        sarif_line_base=15000,
        exposure_divisor=125,
        params=(
            ParamSpec("v50_enforce_childkey_dag_acyclic", "bool_true", True, False, "V50_CHILDKEY_DAG_CYCLE_GUARD_DISABLED"),
            ParamSpec("v50_max_childkey_hop_depth", "int_max", 2, 16, "V50_CHILDKEY_HOP_DEPTH_UNBOUNDED", max_val=2),
            ParamSpec("v50_max_children_per_parent", "int_max", 5, 64, "V50_CHILDKEY_FANOUT_UNBOUNDED", max_val=5),
            ParamSpec("v50_max_compounded_child_take_bps", "int_max", 1800, 7500, "V50_CHILDKEY_COMPOUNDED_TAKE_OVERFLOW", max_val=1800),
            ParamSpec("v50_min_childkey_pending_blocks", "int_min", 7200, 0, "V50_CHILDKEY_PENDING_COOLDOWN_COLLAPSED", min_val=7200),
        ),
    ),
    # =========================================================================
    # Domain C: Commit-Reveal (CRv2/CRv3/Timelocked) & Drand Queue (011..014)
    # =========================================================================
    V50RuleSpec(
        rule_id="VS-V50-011",
        suite_index=11,
        suite_key="suite_11_batch_commit_crv3_weights",
        domain="COMMIT_REVEAL_DRAND",
        name="BatchCommitCrv3WeightsNetuidBindCiphertextCapAndRoundBounds",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "batch-commit-crv3", "timelock"),
        short_desc="batch_commit_crv3_weights omits per-item netuid bind, <= 1024 B ciphertext cap, <= 16 batch items, [1..1000] round lead, or >= 100-block rate limit.",
        full_desc="Detects Bittensor pallet_subtensor::batch_commit_crv3_weights handlers vulnerable to cross-netuid ciphertext substitution, oversized encrypted blob DoS (> 1024 B), unbounded batch cardinality (> 16), past/far-future Drand reveal rounds outside [1..1000], or rapid commit flooding.",
        fixture_filename="v50_11_batch_commit_crv3_guard.py",
        fixture_fn_name="submit_batch_commit_crv3_v50",
        exposure_field="exposed_batch_crv3_rao",
        finney_reason="HIGH_TVL_THIN_SET_BATCH_COMMIT_CRV3_DOS_TARGET",
        finney_pred_id="V50_011",
        finney_desc="high-TVL thin-set batch_commit_crv3 target (TAO >= 33,000, active <= 12)",
        sarif_line_base=15100,
        exposure_divisor=125,
        params=(
            ParamSpec("v50_enforce_crv3_item_netuid_bind", "bool_true", True, False, "V50_BATCH_CRV3_NETUID_BIND_DISABLED"),
            ParamSpec("v50_max_crv3_ciphertext_bytes", "int_max", 1024, 65536, "V50_BATCH_CRV3_CIPHERTEXT_BLOAT", max_val=1024),
            ParamSpec("v50_max_crv3_batch_cardinality", "int_max", 16, 256, "V50_BATCH_CRV3_CARDINALITY_UNBOUNDED", max_val=16),
            ParamSpec("v50_max_crv3_reveal_round_lead", "int_range", 1000, 500000, "V50_BATCH_CRV3_ROUND_LEAD_UNBOUNDED", min_val=1, max_val=1000),
            ParamSpec("v50_min_batch_crv3_rate_limit_blks", "int_min", 100, 0, "V50_BATCH_CRV3_RATE_LIMIT_COLLAPSED", min_val=100),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-012",
        suite_index=12,
        suite_key="suite_12_reveal_mech_salt_reuse",
        domain="COMMIT_REVEAL_DRAND",
        name="RevealMechanismWeightsCrossMecidSaltReuseAndWindowDrift",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-330",
        tags=("security", "external/cwe/cwe-330", "bittensor", "reveal-mechanism-weights", "salt-reuse"),
        short_desc="reveal_mechanism_weights permits cross-mecid salt reuse, < 32-byte salt, > 3-tempo reveal drift, missing preimage domain tag, or out-of-order reveal.",
        full_desc="Detects Bittensor pallet_subtensor::reveal_mechanism_weights handlers vulnerable to cross-mechanism salt reuse leaking uncommitted sub-subnet weights, weak < 32-byte salts, expired reveal windows (> 3 tempos), unbound hash preimages, or reveal-before-commit ordering bugs.",
        fixture_filename="v50_12_reveal_mech_salt_guard.py",
        fixture_fn_name="execute_reveal_mechanism_weights_v50",
        exposure_field="exposed_reveal_mech_salt_rao",
        finney_reason="CONCENTRATED_MULTI_MECH_REVEAL_SALT_REUSE_TARGET",
        finney_pred_id="V50_012",
        finney_desc="concentrated multi-mechanism reveal_mechanism_weights salt-reuse target (TAO >= 20,000, top1 >= 5000, active <= 16)",
        sarif_line_base=15200,
        exposure_divisor=130,
        params=(
            ParamSpec("v50_enforce_unique_salt_per_mecid", "bool_true", True, False, "V50_REVEAL_MECH_SALT_REUSE_ALLOWED"),
            ParamSpec("v50_min_reveal_mech_salt_bytes", "int_min", 32, 4, "V50_REVEAL_MECH_WEAK_SALT_BYTES", min_val=32),
            ParamSpec("v50_max_reveal_mech_window_tempos", "int_range", 3, 25, "V50_REVEAL_MECH_WINDOW_DRIFT", min_val=1, max_val=3),
            ParamSpec("v50_enforce_mech_preimage_domain", "bool_true", True, False, "V50_REVEAL_MECH_PREIMAGE_UNBOUND"),
            ParamSpec("v50_enforce_reveal_after_commit", "bool_true", True, False, "V50_REVEAL_MECH_ORDER_CHECK_DISABLED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-013",
        suite_index=13,
        suite_key="suite_13_cr_version_downgrade",
        domain="COMMIT_REVEAL_DRAND",
        name="CommitRevealVersionDowngradeWithoutTimelockNotice",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-757",
        tags=("security", "external/cwe/cwe-757", "bittensor", "commit-reveal-version", "downgrade-attack"),
        short_desc="sudo_set_commit_reveal_weights_version allows unannounced CRv3->CRv2/plaintext downgrade, < v3 floor, < 7200-block notice, or dropping pending commits.",
        full_desc="Detects Bittensor commit-reveal version controllers vulnerable to silent cryptographic downgrade from CRv3 timelock to CRv2 or plaintext set_weights without governance authorization, >= 7200-block advance notice, pending-commit queue draining, or strict plaintext fallback rejection.",
        fixture_filename="v50_13_cr_version_downgrade_guard.py",
        fixture_fn_name="update_cr_weights_version_v50",
        exposure_field="exposed_cr_downgrade_rao",
        finney_reason="HIGH_TVL_SUPERMAJORITY_CR_VERSION_DOWNGRADE_TARGET",
        finney_pred_id="V50_013",
        finney_desc="high-TVL supermajority CR version downgrade target (TAO >= 45,000, top3 >= 8500 bps)",
        sarif_line_base=15300,
        exposure_divisor=120,
        params=(
            ParamSpec("v50_require_cr_ver_governance_sig", "bool_true", True, False, "V50_CR_VER_GOVERNANCE_SIG_DISABLED"),
            ParamSpec("v50_min_cr_weights_version_floor", "int_min", 3, 0, "V50_CR_VER_DOWNGRADE_FLOOR_COLLAPSED", min_val=3),
            ParamSpec("v50_min_cr_ver_notice_blocks", "int_min", 7200, 0, "V50_CR_VER_NOTICE_TIMELOCK_COLLAPSED", min_val=7200),
            ParamSpec("v50_enforce_drain_pending_cr_queue", "bool_true", True, False, "V50_CR_VER_PENDING_DRAIN_DISABLED"),
            ParamSpec("v50_reject_plaintext_when_cr_active", "bool_true", True, False, "V50_CR_VER_PLAINTEXT_FALLBACK_ALLOWED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-014",
        suite_index=14,
        suite_key="suite_14_drand_backlog_eviction",
        domain="COMMIT_REVEAL_DRAND",
        name="DrandPulseBacklogEvictionRoundGapAndQueueStarvation",
        severity="HIGH",
        security_severity="8.9",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "pallet-drand", "queue-starvation"),
        short_desc="pallet_drand timelocked queue omits <= 256 item cap, <= 10 round-gap stall bound, >= 0.1 TAO commit deposit, FIFO eviction, or expired GC.",
        full_desc="Detects Bittensor pallet_drand timelocked weight-commit queues vulnerable to zero-deposit state bloat (> 256 pending commits/subnet), unhandled Drand round-gap stalls (> 10 missing rounds), honest commit eviction starvation, or leaked expired timelock entries.",
        fixture_filename="v50_14_drand_backlog_eviction_guard.py",
        fixture_fn_name="manage_drand_timelock_queue_v50",
        exposure_field="exposed_drand_queue_starvation_rao",
        finney_reason="THIN_SUPERMAJORITY_DRAND_QUEUE_STARVATION_TARGET",
        finney_pred_id="V50_014",
        finney_desc="thin supermajority Drand queue starvation target (active <= 9, top3 >= 8700 bps)",
        sarif_line_base=15400,
        exposure_divisor=140,
        params=(
            ParamSpec("v50_max_timelock_queue_per_subnet", "int_max", 256, 50000, "V50_DRAND_QUEUE_CAP_UNBOUNDED", max_val=256),
            ParamSpec("v50_max_drand_missing_round_gap", "int_max", 10, 5000, "V50_DRAND_ROUND_GAP_UNBOUNDED", max_val=10),
            ParamSpec("v50_min_timelock_commit_deposit_rao", "int_min", 100_000_000, 0, "V50_DRAND_COMMIT_DEPOSIT_COLLAPSED", min_val=100_000_000),
            ParamSpec("v50_enforce_drand_fifo_eviction", "bool_true", True, False, "V50_DRAND_FIFO_EVICTION_DISABLED"),
            ParamSpec("v50_enforce_expired_timelock_gc", "bool_true", True, False, "V50_DRAND_EXPIRED_GC_DISABLED"),
        ),
    ),
    # =========================================================================
    # Domain D: Subtensor Frontier EVM Precompiles & Cross-VM Bridges (015..019)
    # =========================================================================
    V50RuleSpec(
        rule_id="VS-V50-015",
        suite_index=15,
        suite_key="suite_15_evm_staking_precompile_v2",
        domain="EVM_PRECOMPILES",
        name="EvmStakingPrecompileV2CallerSpoofGasGriefAndWeiDustLoss",
        severity="CRITICAL",
        security_severity="9.7",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "evm-precompile-0x0805", "staking-v2"),
        short_desc="StakingPrecompileV2 (0x0805) omits H160->SS58 caller binding, DELEGATECALL block, >= 50k gas stipend, exact 1e9 wei/rao divisibility, or <= 200 bps slippage.",
        full_desc="Detects Subtensor Frontier EVM StakingPrecompileV2 (0x0805) integrations vulnerable to caller/origin spoofing, DELEGATECALL context hijacks, gas-stipend griefing (< 50,000 gas), silent 10^9 wei-to-rao modulo dust truncation, or unbounded staking slippage (> 200 bps).",
        fixture_filename="v50_15_evm_staking_v2_precompile_guard.py",
        fixture_fn_name="dispatch_evm_staking_v2_0x0805_v50",
        exposure_field="exposed_evm_staking_v2_rao",
        finney_reason="DEEP_POOL_EVM_STAKING_V2_0X0805_BRIDGE_TARGET",
        finney_pred_id="V50_015",
        finney_desc="deep-pool EVM StakingPrecompileV2 0x0805 target (TAO >= 50,000, alpha_out >= 3.5M)",
        sarif_line_base=15500,
        exposure_divisor=120,
        params=(
            ParamSpec("v50_enforce_staking_v2_h160_binding", "bool_true", True, False, "V50_EVM_0805_CALLER_BINDING_DISABLED"),
            ParamSpec("v50_reject_delegatecall_staking_v2", "bool_true", True, False, "V50_EVM_0805_DELEGATECALL_ALLOWED"),
            ParamSpec("v50_min_staking_v2_gas_stipend", "int_min", 50000, 2300, "V50_EVM_0805_GAS_STIPEND_TOO_LOW", min_val=50000),
            ParamSpec("v50_enforce_wei_1e9_rao_exact", "bool_true", True, False, "V50_EVM_0805_WEI_DUST_TRUNCATION"),
            ParamSpec("v50_max_staking_v2_slippage_bps", "int_max", 200, 5000, "V50_EVM_0805_SLIPPAGE_UNBOUNDED", max_val=200),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-016",
        suite_index=16,
        suite_key="suite_16_evm_neuron_precompile",
        domain="EVM_PRECOMPILES",
        name="EvmNeuronPrecompileWeightArrayDosVersionKeyAndStaticcallGuard",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "evm-precompile-0x0804", "neuron-precompile"),
        short_desc="NeuronPrecompile (0x0804) permits > 256 weight array DoS, unchecked version_key, STATICCALL mutation, missing hotkey auth, or < 2500 gas/UID.",
        full_desc="Detects Subtensor Frontier EVM NeuronPrecompile (0x0804) handlers vulnerable to unbounded UID/weight array gas-exhaustion DoS (> 256 elements), stale version_key replay, STATICCALL state-mutation violations, unauthorized hotkey calls, or under-metered per-UID gas pricing.",
        fixture_filename="v50_16_evm_neuron_precompile_guard.py",
        fixture_fn_name="dispatch_evm_neuron_0x0804_v50",
        exposure_field="exposed_evm_neuron_precompile_rao",
        finney_reason="THIN_ACTIVE_HIGH_TVL_EVM_NEURON_0X0804_TARGET",
        finney_pred_id="V50_016",
        finney_desc="thin-active high-TVL EVM NeuronPrecompile 0x0804 target (active <= 10, TAO >= 20,000)",
        sarif_line_base=15600,
        exposure_divisor=130,
        params=(
            ParamSpec("v50_max_neuron_precompile_uids_len", "int_max", 256, 16384, "V50_EVM_0804_WEIGHT_ARRAY_DOS", max_val=256),
            ParamSpec("v50_enforce_neuron_0804_ver_key", "bool_true", True, False, "V50_EVM_0804_VERSION_KEY_UNCHECKED"),
            ParamSpec("v50_reject_staticcall_state_write", "bool_true", True, False, "V50_EVM_0804_STATICCALL_MUTATION"),
            ParamSpec("v50_enforce_neuron_0804_hotkey_sig", "bool_true", True, False, "V50_EVM_0804_HOTKEY_AUTH_DISABLED"),
            ParamSpec("v50_min_neuron_0804_gas_per_uid", "int_min", 2500, 10, "V50_EVM_0804_GAS_UNDERMETERED", min_val=2500),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-017",
        suite_index=17,
        suite_key="suite_17_evm_metagraph_precompile",
        domain="EVM_PRECOMPILES",
        name="EvmMetagraphPrecompileUnboundedReadAmplificationAndStaleOracle",
        severity="HIGH",
        security_severity="8.8",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "evm-precompile-0x0802", "metagraph-oracle"),
        short_desc="MetagraphPrecompile (0x0802) permits > 64 UID unbounded read amplification, > 10-block stale views, unmetered reads, unregistered netuids, or spot oracle.",
        full_desc="Detects Subtensor Frontier EVM MetagraphPrecompile (0x0802) consumers and handlers vulnerable to full-metagraph read-amplification DoS (> 64 UIDs/call), stale block-view price/stake reads (> 10 blocks), unmetered storage reads, unregistered netuid fallbacks, or manipulable spot pricing.",
        fixture_filename="v50_17_evm_metagraph_precompile_guard.py",
        fixture_fn_name="query_evm_metagraph_0x0802_v50",
        exposure_field="exposed_evm_metagraph_rao",
        finney_reason="HIGH_ALPHA_IN_EVM_METAGRAPH_0X0802_ORACLE_TARGET",
        finney_pred_id="V50_017",
        finney_desc="high alpha_in EVM MetagraphPrecompile 0x0802 oracle target (alpha_in >= 3.2M, top1 >= 4400 bps)",
        sarif_line_base=15700,
        exposure_divisor=145,
        params=(
            ParamSpec("v50_max_metagraph_page_uids", "int_max", 64, 4096, "V50_EVM_0802_UNBOUNDED_READ_AMP", max_val=64),
            ParamSpec("v50_max_metagraph_block_lag", "int_max", 10, 500, "V50_EVM_0802_STALE_BLOCK_ORACLE", max_val=10),
            ParamSpec("v50_enforce_metagraph_gas_meter", "bool_true", True, False, "V50_EVM_0802_GAS_METERING_DISABLED"),
            ParamSpec("v50_reject_unregistered_netuid_0802", "bool_true", True, False, "V50_EVM_0802_UNREGISTERED_NETUID"),
            ParamSpec("v50_enforce_0802_ema_price_oracle", "bool_true", True, False, "V50_EVM_0802_SPOT_ORACLE_EXPOSED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-018",
        suite_index=18,
        suite_key="suite_18_evm_subnet_precompile",
        domain="EVM_PRECOMPILES",
        name="EvmSubnetPrecompileUnauthorizedHyperparamAndDelegatecallOrigin",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "evm-precompile-0x0803", "subnet-precompile"),
        short_desc="SubnetPrecompile (0x0803) omits owner H160 binding, DELEGATECALL block, >= 360-block hyperparam cooldown, chain-id 964 lock, or param bounds.",
        full_desc="Detects Subtensor Frontier EVM SubnetPrecompile (0x0803) administration handlers vulnerable to unauthorized hyperparameter overwrites via unchecked H160 origin, DELEGATECALL spoofing, rapid hyperparam thrashing (< 360 blocks), cross-chain replay (missing chain-id 964), or out-of-range values.",
        fixture_filename="v50_18_evm_subnet_precompile_guard.py",
        fixture_fn_name="dispatch_evm_subnet_0x0803_v50",
        exposure_field="exposed_evm_subnet_precompile_rao",
        finney_reason="ULTRA_TOP1_EVM_SUBNET_0X0803_HYPERPARAM_TARGET",
        finney_pred_id="V50_018",
        finney_desc="ultra-top1 EVM SubnetPrecompile 0x0803 hyperparam target (top1 >= 7000 bps, active <= 16)",
        sarif_line_base=15800,
        exposure_divisor=125,
        params=(
            ParamSpec("v50_enforce_subnet_0803_owner_h160", "bool_true", True, False, "V50_EVM_0803_OWNER_ORIGIN_DISABLED"),
            ParamSpec("v50_reject_delegatecall_subnet_0803", "bool_true", True, False, "V50_EVM_0803_DELEGATECALL_ALLOWED"),
            ParamSpec("v50_min_evm_hyperparam_cooldown_blk", "int_min", 360, 0, "V50_EVM_0803_COOLDOWN_COLLAPSED", min_val=360),
            ParamSpec("v50_enforce_subnet_0803_chain_964", "bool_true", True, False, "V50_EVM_0803_CHAIN_ID_964_DISABLED"),
            ParamSpec("v50_enforce_subnet_0803_param_clamp", "bool_true", True, False, "V50_EVM_0803_PARAM_CLAMP_DISABLED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-019",
        suite_index=19,
        suite_key="suite_19_evm_ed_sr25519_verify",
        domain="EVM_PRECOMPILES",
        name="EvmEd25519Sr25519VerifyPrecompileMalleabilityAndMsgLenDos",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-347",
        tags=("security", "external/cwe/cwe-347", "bittensor", "evm-precompile-0x0402", "sr25519-verify"),
        short_desc="Ed25519/Sr25519 Verify precompile (0x0402/0x0403) accepts malleable scalars, > 4096 B msg DoS, identity pubkeys, non-64 B sigs, or < 15k gas floor.",
        full_desc="Detects Subtensor Frontier EVM Ed25519Verify (0x0402) and Sr25519Verify (0x0403) precompile bridges vulnerable to signature malleability (non-canonical S >= L), unbounded message hashing DoS (> 4096 B), small-order/identity public keys, malformed signature lengths (!= 64 B), or underpriced gas.",
        fixture_filename="v50_19_evm_ed_sr25519_verify_guard.py",
        fixture_fn_name="verify_evm_ed_sr25519_0x0402_v50",
        exposure_field="exposed_evm_sig_verify_rao",
        finney_reason="HIGH_TVL_EVM_ED_SR25519_VERIFY_BRIDGE_TARGET",
        finney_pred_id="V50_019",
        finney_desc="high-TVL EVM Ed25519/Sr25519 Verify 0x0402/0x0403 target (TAO >= 50,000, active <= 13)",
        sarif_line_base=15900,
        exposure_divisor=125,
        params=(
            ParamSpec("v50_enforce_canonical_ed_sr_scalar", "bool_true", True, False, "V50_EVM_0402_MALLEABLE_SCALAR_ALLOWED"),
            ParamSpec("v50_max_sig_verify_msg_bytes", "int_max", 4096, 1048576, "V50_EVM_0402_MSG_LEN_DOS_UNBOUNDED", max_val=4096),
            ParamSpec("v50_reject_identity_pubkey_0402", "bool_true", True, False, "V50_EVM_0402_IDENTITY_PUBKEY_ALLOWED"),
            ParamSpec("v50_enforce_exact_64byte_sig_0402", "bool_true", True, False, "V50_EVM_0402_SIG_LEN_UNCHECKED"),
            ParamSpec("v50_min_sig_verify_gas_floor", "int_min", 15000, 100, "V50_EVM_0402_GAS_FLOOR_UNDERPRICED", min_val=15000),
        ),
    ),
    # =========================================================================
    # Domain E: Extrinsics, Coldkey/Proxy Lifecycle & Subnet Governance (020..023)
    # =========================================================================
    V50RuleSpec(
        rule_id="VS-V50-020",
        suite_index=20,
        suite_key="suite_20_coldkey_swap_arbitration",
        domain="GOVERNANCE_LIFECYCLE",
        name="ColdkeySwapArbitrationCancelWindowAndStakeFreezeBypass",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "schedule-swap-coldkey", "arbitration"),
        short_desc="schedule_swap_coldkey omits dispute lock, >= 7200-block cancel window, stake/unstake freeze, contested-swap multisig arbitration, or >= 1 TAO deposit.",
        full_desc="Detects Bittensor pallet_subtensor::schedule_swap_coldkey dispute-resolution handlers vulnerable to contested coldkey takeover races lacking a >= 7200-block cancellation window, full stake/unstake freeze during arbitration, multisig dispute escalation, or >= 1 TAO anti-spam bond.",
        fixture_filename="v50_20_coldkey_swap_arbitration_guard.py",
        fixture_fn_name="handle_coldkey_swap_arbitration_v50",
        exposure_field="exposed_coldkey_arbitration_rao",
        finney_reason="DEEP_TVL_COLDKEY_SWAP_ARBITRATION_TARGET",
        finney_pred_id="V50_020",
        finney_desc="deep-TVL coldkey-swap arbitration target (TAO >= 54,000, top3 >= 7700 bps)",
        sarif_line_base=16000,
        exposure_divisor=120,
        params=(
            ParamSpec("v50_enforce_swap_dispute_lock", "bool_true", True, False, "V50_CKSWAP_DISPUTE_LOCK_DISABLED"),
            ParamSpec("v50_min_swap_cancel_window_blocks", "int_min", 7200, 0, "V50_CKSWAP_CANCEL_WINDOW_COLLAPSED", min_val=7200),
            ParamSpec("v50_enforce_full_stake_freeze_swap", "bool_true", True, False, "V50_CKSWAP_STAKE_FREEZE_DISABLED"),
            ParamSpec("v50_require_contested_swap_multisig", "bool_true", True, False, "V50_CKSWAP_ARBITRATION_MULTISIG_DISABLED"),
            ParamSpec("v50_min_swap_arbitration_bond_rao", "int_min", 1_000_000_000, 0, "V50_CKSWAP_ARBITRATION_BOND_COLLAPSED", min_val=1_000_000_000),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-021",
        suite_index=21,
        suite_key="suite_21_register_network_identity",
        domain="GOVERNANCE_LIFECYCLE",
        name="RegisterNetworkWithIdentityLockCostFloorAndMetadataBloat",
        severity="HIGH",
        security_severity="8.9",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "register-network-with-identity", "subnet-registration"),
        short_desc="register_network_with_identity weakens >= 100 TAO lock cost, > 1024 B metadata cap, strict HTTPS URL check, lock-cost conservation, or >= 720-block rate limit.",
        full_desc="Detects Bittensor pallet_subtensor::register_network_with_identity handlers vulnerable to sub-100 TAO subnet squatting, oversized on-chain identity metadata bloat (> 1024 B), phishing/non-HTTPS identity URLs, lock-cost recycle accounting mismatch, or rapid registration flooding.",
        fixture_filename="v50_21_register_network_identity_guard.py",
        fixture_fn_name="register_network_with_identity_v50",
        exposure_field="exposed_network_identity_reg_rao",
        finney_reason="HIGH_ALPHA_IN_NETWORK_IDENTITY_REG_TARGET",
        finney_pred_id="V50_021",
        finney_desc="high alpha_in register_network_with_identity target (alpha_in >= 3.1M, TAO >= 15,000)",
        sarif_line_base=16100,
        exposure_divisor=140,
        params=(
            ParamSpec("v50_min_network_lock_cost_rao", "int_min", 100_000_000_000, 0, "V50_NETREG_LOCK_COST_FLOOR_COLLAPSED", min_val=100_000_000_000),
            ParamSpec("v50_max_subnet_identity_meta_bytes", "int_max", 1024, 131072, "V50_NETREG_IDENTITY_METADATA_BLOAT", max_val=1024),
            ParamSpec("v50_enforce_identity_https_only", "bool_true", True, False, "V50_NETREG_IDENTITY_HTTPS_DISABLED"),
            ParamSpec("v50_enforce_lock_cost_conservation", "bool_true", True, False, "V50_NETREG_LOCK_CONSERVATION_DISABLED"),
            ParamSpec("v50_min_netreg_rate_limit_blocks", "int_min", 720, 0, "V50_NETREG_RATE_LIMIT_COLLAPSED", min_val=720),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-022",
        suite_index=22,
        suite_key="suite_22_pure_proxy_announce_delay",
        domain="GOVERNANCE_LIFECYCLE",
        name="PureProxyZeroDelayAnnounceTakeoverAndCallHashMismatch",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "pallet-proxy", "pure-proxy-announce"),
        short_desc="pallet_proxy::announce / proxy_announced allows < 720-block delay, call-hash mismatch, missing reject_announcement hook, > 8 pending calls, or ProxyType::Any.",
        full_desc="Detects Substrate/Subtensor pure-proxy announcement controllers vulnerable to zero-delay takeover (< 720 blocks), substituted call-hash execution mismatch, disabled real-account reject_announcement defense, pending announcement queue spam (> 8), or unrestricted ProxyType::Any on pure proxies.",
        fixture_filename="v50_22_pure_proxy_announce_guard.py",
        fixture_fn_name="execute_pure_proxy_announced_v50",
        exposure_field="exposed_pure_proxy_announce_rao",
        finney_reason="CONCENTRATED_HIGH_TVL_PURE_PROXY_ANNOUNCE_TARGET",
        finney_pred_id="V50_022",
        finney_desc="concentrated high-TVL pure-proxy announce target (TAO >= 33,000, top1 >= 5000 bps)",
        sarif_line_base=16200,
        exposure_divisor=125,
        params=(
            ParamSpec("v50_min_pure_proxy_delay_blocks", "int_min", 720, 0, "V50_PURE_PROXY_DELAY_COLLAPSED", min_val=720),
            ParamSpec("v50_enforce_announced_call_hash_eq", "bool_true", True, False, "V50_PURE_PROXY_CALL_HASH_UNCHECKED"),
            ParamSpec("v50_require_reject_announcement_hook", "bool_true", True, False, "V50_PURE_PROXY_REJECT_HOOK_DISABLED"),
            ParamSpec("v50_max_pending_proxy_announcements", "int_max", 8, 256, "V50_PURE_PROXY_QUEUE_UNBOUNDED", max_val=8),
            ParamSpec("v50_reject_any_type_on_pure_proxy", "bool_true", True, False, "V50_PURE_PROXY_TYPE_ANY_ALLOWED"),
        ),
    ),
    V50RuleSpec(
        rule_id="VS-V50-023",
        suite_index=23,
        suite_key="suite_23_owner_cut_tempo_boundary",
        domain="GOVERNANCE_LIFECYCLE",
        name="SubnetOwnerCutSpikeAndTempoBoundaryEmissionSkew",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "subnet-owner-cut", "tempo-boundary"),
        short_desc="SubnetOwnerCut permits > 1800 bps owner cut, > 200 bps step hike, < 7200-block notice, mid-tempo activation skew, or broken emission conservation.",
        full_desc="Detects Bittensor SubnetOwnerCut and tempo-boundary emission schedulers vulnerable to sudden > 1800 bps owner fee spikes, > 200 bps unannounced step increases, sub-7200-block notice bypasses, mid-tempo fee skimming on accrued emissions, or non-zero owner+validator+miner rao drift.",
        fixture_filename="v50_23_owner_cut_tempo_guard.py",
        fixture_fn_name="schedule_subnet_owner_cut_v50",
        exposure_field="exposed_owner_cut_tempo_rao",
        finney_reason="NONSTANDARD_TEMPO_OR_ULTRA_TOP1_OWNER_CUT_TARGET",
        finney_pred_id="V50_023",
        finney_desc="non-standard tempo or ultra-top1 SubnetOwnerCut target (tempo != 360 or top1 >= 7500 bps)",
        sarif_line_base=16300,
        exposure_divisor=125,
        params=(
            ParamSpec("v50_max_subnet_owner_cut_bps", "int_max", 1800, 6500, "V50_OWNER_CUT_CEILING_EXCEEDED", max_val=1800),
            ParamSpec("v50_max_owner_cut_step_hike_bps", "int_max", 200, 3000, "V50_OWNER_CUT_STEP_HIKE_UNBOUNDED", max_val=200),
            ParamSpec("v50_min_owner_cut_notice_blocks", "int_min", 7200, 0, "V50_OWNER_CUT_NOTICE_COLLAPSED", min_val=7200),
            ParamSpec("v50_enforce_tempo_aligned_cut_start", "bool_true", True, False, "V50_OWNER_CUT_MID_TEMPO_SKEW"),
            ParamSpec("v50_enforce_owner_cut_conservation", "bool_true", True, False, "V50_OWNER_CUT_CONSERVATION_DISABLED"),
        ),
    ),
)

V50_RULE_BY_ID = {spec.rule_id: spec for spec in V50_RULE_SPECS}

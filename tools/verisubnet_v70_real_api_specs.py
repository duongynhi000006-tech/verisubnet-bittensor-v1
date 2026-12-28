#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V7.0 -- Declarative Registry of 25 Real-API Bittensor SDK, Subtensor Extrinsic,
Yuma Consensus, dTAO AMM, Axon/Dendrite/Epistula & Subtensor Frontier EVM Rules
(VS-V70-001 .. VS-V70-025: 125 -> 150 Rules Mega-Milestone).

Every rule targets real idiomatic Bittensor Python SDK / Subtensor / substrateinterface /
Subtensor-EVM APIs and real Finney Mainnet on-chain state invariants across Block #9,800,186
(T0) -> Block #9,803,883 (T1), with zero synthetic rule tokens.

100% Pure Python 3.10+ standard library, zero PyPI deps, zero socket/DNS, zero ast.Assert,
zero bare except, exact integer rao/bps/wei accounting.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535
KAPPA_MAJORITY_MIN = 32_768
IEEE754_EXACT_INT_LIMIT = 1 << 53


@dataclass(frozen=True)
class V70RealApiRuleSpec:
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
    bittensor_surfaces: Tuple[str, ...]
    cross_vm_boundary: bool
    # Real Python AST call / extrinsic / hazard matchers (zero synthetic tokens)
    call_names: Tuple[str, ...]
    compose_call_functions: Tuple[str, ...]
    required_context_tokens: Tuple[str, ...]
    expr_hazard_kind: str  # "" | "float_rao_math" | "private_ip_axon" | "epistula_headers"
    # 4-Bit Guard Provenance markers evaluated across transitive call closure
    domain_pin_markers: Tuple[str, ...]
    invariant_markers: Tuple[str, ...]
    integer_rao_markers: Tuple[str, ...]
    authority_lock_markers: Tuple[str, ...]
    # Real vulnerable keyword triggers (e.g. allow_partial=True, version_key=0, delay=0)
    forbidden_kwarg_values: Tuple[Tuple[str, Any], ...]
    # Deterministic autofix specification for real SDK source remediation
    fix_search_token: str
    fix_replacement_code: str
    fix_description: str
    # Real Finney on-chain metadata
    finney_reason: str
    sarif_line_base: int
    exposure_divisor: int


def _top1_bps(sub: Mapping[str, Any]) -> int:
    tv = sub.get("top_validators", [])
    return int(tv[0].get("stake_weight_share_bps", 0)) if tv else 0


def _top3_bps(sub: Mapping[str, Any]) -> int:
    tv = sub.get("top_validators", [])
    return sum(int(x.get("stake_weight_share_bps", 0)) for x in tv[:3])


def _top1_direct_alpha_rao(sub: Mapping[str, Any]) -> int:
    tv = sub.get("top_validators", [])
    return int(tv[0].get("direct_alpha_stake_rao", 0)) if tv else 0


def _root_and_alpha_totals_rao(sub: Mapping[str, Any]) -> Tuple[int, int]:
    tv = sub.get("top_validators", [])
    root_sum = sum(int(x.get("direct_root_tao_stake_rao", 0)) for x in tv)
    alpha_sum = sum(int(x.get("direct_alpha_stake_rao", 0)) for x in tv)
    return root_sum, alpha_sum


def compute_exact_dtao_1000_tao_impact_bps(tao_pool_rao: int, alpha_in_rao: int) -> int:
    """Exact integer-rao price impact (bps) of a 1,000 TAO constant-product dTAO stake."""
    if tao_pool_rao <= 0 or alpha_in_rao <= 0:
        return BPS_DENOMINATOR
    trade_rao = 1_000 * RAO_PER_TAO
    # Spot rate = alpha_in / tao_pool; effective rate = (alpha_in * trade) / (tao_pool + trade) / trade
    # Impact = 1 - tao_pool / (tao_pool + trade) = trade / (tao_pool + trade)
    return (trade_rao * BPS_DENOMINATOR) // (tao_pool_rao + trade_rao)


def compute_exact_single_validator_drain_bps(
    tao_pool_rao: int, alpha_in_rao: int, validator_alpha_rao: int
) -> int:
    """Exact integer-rao TAO pool drain (bps) if top-1 validator unstakes direct Alpha."""
    if tao_pool_rao <= 0 or alpha_in_rao <= 0 or validator_alpha_rao <= 0:
        return 0
    tao_out_rao = (tao_pool_rao * validator_alpha_rao) // (alpha_in_rao + validator_alpha_rao)
    return (tao_out_rao * BPS_DENOMINATOR) // tao_pool_rao


def compute_u16_stake_weight_quant_drift(sub: Mapping[str, Any]) -> int:
    """Exact u16 quantization shortfall (65535 - sum(stake_weight_nonzero_u16))."""
    sw = sub.get("stake_weight_nonzero_u16", [])
    if not sw:
        return 0
    total = sum(int(x) for x in sw)
    return max(0, U16_MAX - total)


def evaluate_v70_finney_invariant(
    rule_id: str,
    sub: Mapping[str, Any],
    delta_sub: Optional[Mapping[str, Any]] = None,
) -> Tuple[bool, int, str, Dict[str, Any]]:
    """
    Evaluate real Finney Mainnet on-chain state invariants using exact integer rao/bps math.
    Returns (triggered, exposed_rao, evidence_summary, measured_metrics).
    """
    tao_rao = int(sub["subnet_tao_pool_rao"])
    ain_rao = int(sub["subnet_alpha_in_rao"])
    aout_rao = int(sub["subnet_alpha_out_rao"])
    act = int(sub["active_neurons"])
    sub_n = int(sub["subnetwork_n"])
    max_v = int(sub["max_allowed_validators"])
    tempo = int(sub["tempo_blocks"])
    kappa = int(sub["kappa_u16"])
    sw_vec = [int(x) for x in sub.get("stake_weight_nonzero_u16", [])]
    sw_drift = compute_u16_stake_weight_quant_drift(sub)
    t1_bps = _top1_bps(sub)
    t3_bps = _top3_bps(sub)
    t1_alpha_rao = _top1_direct_alpha_rao(sub)
    root_top_rao, alpha_top_rao = _root_and_alpha_totals_rao(sub)
    root_share_bps = (
        (root_top_rao * BPS_DENOMINATOR) // max(1, root_top_rao + alpha_top_rao)
    )
    overhang_bps = (aout_rao * BPS_DENOMINATOR) // max(1, ain_rao)
    impact_1k_bps = compute_exact_dtao_1000_tao_impact_bps(tao_rao, ain_rao)
    top1_drain_bps = compute_exact_single_validator_drain_bps(tao_rao, ain_rao, t1_alpha_rao)
    vpermit_util_bps = (act * BPS_DENOMINATOR) // max(1, max_v)
    k_prod = tao_rao * ain_rao
    k_exceeds_f64 = k_prod > IEEE754_EXACT_INT_LIMIT

    d_tao_bps = int(delta_sub.get("tao_pool_delta_bps", 0)) if delta_sub else 0
    d_spot_bps = int(delta_sub.get("spot_price_delta_bps", 0)) if delta_sub else 0
    d_kisqrt_bps = int(delta_sub.get("k_isqrt_delta_bps", 0)) if delta_sub else 0
    hhi_t1 = int(delta_sub.get("hhi_t1_bps", 0)) if delta_sub else 0
    gini_t1 = int(delta_sub.get("gini_t1_e6", 0)) if delta_sub else 0
    nak_t1 = int(delta_sub.get("nakamoto_50_t1", 1 if t1_bps > 5_000 else 2)) if delta_sub else (1 if t1_bps > 5_000 else 2)

    spec = V70_SPEC_BY_ID[rule_id]
    base_exp = max(1, tao_rao // spec.exposure_divisor)

    if rule_id == "VS-V70-001":
        hit = impact_1k_bps >= 150 and nak_t1 <= 2 and act <= 25
        return hit, (base_exp if hit else 0), f"1000-TAO dTAO impact={impact_1k_bps} bps, nakamoto_50={nak_t1}, active_neurons={act}", {"impact_1k_bps": impact_1k_bps, "nakamoto_50": nak_t1}
    if rule_id == "VS-V70-002":
        hit = top1_drain_bps >= 1_200 and tao_rao >= 15_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"top1 direct-Alpha unstake drains {top1_drain_bps} bps of {tao_rao} rao TAO pool", {"top1_drain_bps": top1_drain_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V70-003":
        hit = tao_rao >= 30_000 * RAO_PER_TAO and abs(d_kisqrt_bps) >= 5
        return hit, (base_exp if hit else 0), f"T0->T1 k_isqrt delta={d_kisqrt_bps} bps on {tao_rao} rao TAO pool", {"k_isqrt_delta_bps": d_kisqrt_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V70-004":
        hit = t1_bps >= 4_500 and act <= 20
        return hit, (base_exp if hit else 0), f"top1 stake share={t1_bps} bps across active_neurons={act} (childkey take leverage)", {"top1_share_bps": t1_bps, "active_neurons": act}
    if rule_id == "VS-V70-005":
        hit = root_top_rao >= 900_000 * RAO_PER_TAO and root_share_bps >= 4_500 and tao_rao >= 15_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"SN0 root stake share={root_share_bps} bps ({root_top_rao} rao root vs {alpha_top_rao} rao alpha)", {"root_share_bps": root_share_bps, "root_top_rao": root_top_rao}
    if rule_id == "VS-V70-006":
        hit = nak_t1 == 1 and t1_bps > 5_000
        return hit, (base_exp if hit else 0), f"unilateral Nakamoto-50=1 (top1={t1_bps} bps) amplifies plaintext set_weights capture", {"nakamoto_50": nak_t1, "top1_share_bps": t1_bps}
    if rule_id == "VS-V70-007":
        hit = tempo <= 360 and hhi_t1 >= 3_500
        return hit, (base_exp if hit else 0), f"tempo={tempo} blocks with HHI={hhi_t1} bps elevates commit-reveal weight-copying payoff", {"tempo_blocks": tempo, "hhi_t1_bps": hhi_t1}
    if rule_id == "VS-V70-008":
        hit = (tempo != 360) or (t1_bps >= 5_500 and act <= 12)
        return hit, (base_exp if hit else 0), f"non-standard tempo={tempo} blocks / concentrated validator set (top1={t1_bps} bps, act={act})", {"tempo_blocks": tempo, "top1_share_bps": t1_bps}
    if rule_id == "VS-V70-009":
        hit = sw_drift >= 6 and act <= 25
        return hit, (base_exp if hit else 0), f"on-chain StakeWeight u16 quantization shortfall={sw_drift} (65535 - {sum(sw_vec)}) across {len(sw_vec)} nonzero weights", {"u16_quant_drift": sw_drift, "nonzero_weights": len(sw_vec)}
    if rule_id == "VS-V70-010":
        hit = kappa < KAPPA_MAJORITY_MIN and vpermit_util_bps <= 2_500 and act <= 20
        return hit, (base_exp if hit else 0), f"kappa={kappa} (<32768 tie gap) with active/max_validators={act}/{max_v} ({vpermit_util_bps} bps)", {"kappa_u16": kappa, "vpermit_util_bps": vpermit_util_bps}
    if rule_id == "VS-V70-011":
        hit = tao_rao >= 45_000 * RAO_PER_TAO and t1_bps >= 3_000
        return hit, (base_exp if hit else 0), f"high-TVL coldkey swap blast radius: tao_pool={tao_rao} rao, top1={t1_bps} bps", {"tao_pool_rao": tao_rao, "top1_share_bps": t1_bps}
    if rule_id == "VS-V70-012":
        hit = (sub_n > 256) or (act <= 10 and sub_n >= 256)
        return hit, (base_exp if hit else 0), f"registration/pruning skew: subnetwork_n={sub_n}, active_neurons={act}, max_validators={max_v}", {"subnetwork_n": sub_n, "active_neurons": act}
    if rule_id == "VS-V70-013":
        hit = t3_bps >= 8_500 and tao_rao >= 19_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"Top-3 coalition={t3_bps} bps on tao_pool={tao_rao} rao magnifies proxy unstake blast radius", {"top3_share_bps": t3_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V70-014":
        hit = tao_rao >= 30_000 * RAO_PER_TAO and overhang_bps >= 13_000
        return hit, (base_exp if hit else 0), f"non-atomic batch risk on alpha_overhang={overhang_bps} bps and tao_pool={tao_rao} rao", {"overhang_bps": overhang_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V70-015":
        hit = (max_v == 1) or (tao_rao >= 50_000 * RAO_PER_TAO and act <= 13)
        return hit, (base_exp if hit else 0), f"subnet governance capture exposure: max_validators={max_v}, active_neurons={act}, tao_pool={tao_rao} rao", {"max_allowed_validators": max_v, "active_neurons": act}
    if rule_id == "VS-V70-016":
        hit = act <= 12 and len(sw_vec) <= 15
        return hit, (base_exp if hit else 0), f"sparse validator topology (active={act}, nonzero_sw={len(sw_vec)}) heightens Axon eclipse/SSRF risk", {"active_neurons": act, "nonzero_sw": len(sw_vec)}
    if rule_id == "VS-V70-017":
        hit = sub_n >= 256 and act <= 16 and t3_bps >= 8_500
        return hit, (base_exp if hit else 0), f"high miner/validator fan-in (n={sub_n}, act={act}, top3={t3_bps} bps) requires strict Axon blacklist/verify", {"subnetwork_n": sub_n, "top3_share_bps": t3_bps}
    if rule_id == "VS-V70-018":
        hit = (tempo != 360) or (tao_rao >= 45_000 * RAO_PER_TAO and act <= 12)
        return hit, (base_exp if hit else 0), f"Dendrite tempo-sync hazard: tempo={tempo}, active={act}, tao_pool={tao_rao} rao", {"tempo_blocks": tempo, "active_neurons": act}
    if rule_id == "VS-V70-019":
        hit = gini_t1 >= 750_000 and act <= 20
        return hit, (base_exp if hit else 0), f"high validator Gini={gini_t1}/1e6 across active={act} amplifies Epistula replay impact", {"gini_t1_e6": gini_t1, "active_neurons": act}
    if rule_id == "VS-V70-020":
        hit = tao_rao >= 50_000 * RAO_PER_TAO and t1_alpha_rao >= 400_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"whale validator custody exposure: top1_alpha={t1_alpha_rao} rao on tao_pool={tao_rao} rao", {"top1_direct_alpha_rao": t1_alpha_rao, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V70-021":
        hit = tao_rao >= 32_000 * RAO_PER_TAO and aout_rao >= 3_500_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"deep dTAO pool (tao={tao_rao} rao, alpha_out={aout_rao} rao) magnifies EVM 0x0805 wei->rao rounding drift", {"tao_pool_rao": tao_rao, "alpha_out_rao": aout_rao}
    if rule_id == "VS-V70-022":
        hit = t1_bps >= 4_800 and tao_rao >= 19_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"concentrated cross-VM associate_evm_key takeover risk: top1={t1_bps} bps, tao_pool={tao_rao} rao", {"top1_share_bps": t1_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V70-023":
        hit = abs(d_spot_bps) >= 15 and tao_rao >= 15_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"T0->T1 spot_price_delta={d_spot_bps} bps on tao_pool={tao_rao} rao exposes EVM 0x0802/0x0803 staticcall arb", {"spot_price_delta_bps": d_spot_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V70-024":
        hit = tao_rao >= 54_000 * RAO_PER_TAO and hhi_t1 >= 2_500
        return hit, (base_exp if hit else 0), f"high-TVL HHI={hhi_t1} bps on tao_pool={tao_rao} rao elevates EVM 0x0402/withdraw signature-malleability risk", {"hhi_t1_bps": hhi_t1, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V70-025":
        hit = k_exceeds_f64 and overhang_bps >= 15_000 and tao_rao >= 15_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"dTAO k={k_prod} exceeds IEEE-754 float64 2^53 exact integer bound with overhang={overhang_bps} bps (d_tao={d_tao_bps} bps)", {"k_exceeds_float64_exact": k_exceeds_f64, "overhang_bps": overhang_bps}
    return False, 0, "", {}


V70_REAL_API_RULE_SPECS: Tuple[V70RealApiRuleSpec, ...] = (
    # =========================================================================
    # Domain K: Real Bittensor Staking, dTAO AMM & Delegation Extrinsics (001..005)
    # =========================================================================
    V70RealApiRuleSpec(
        rule_id="VS-V70-001",
        suite_index=1,
        suite_key="suite_01_add_stake_unbounded_slippage",
        domain="REAL_API_STAKING_DTAO_SDK",
        name="BittensorAddStakeUnboundedSlippageAndPartialFill",
        severity="CRITICAL",
        security_severity="9.7",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "add-stake", "dtao-slippage"),
        short_desc="Real Bittensor add_stake / add_stake_limit call allows partial fill or omits safe_staking, rate_tolerance/limit_price slippage bound, or wait_for_finalization.",
        full_desc="Detects real bittensor.Subtensor add_stake, add_stake_multiple, and substrateinterface compose_call('SubtensorModule', 'add_stake_limit') invocations that set allow_partial=True or safe_staking=False or omit explicit rate_tolerance/limit_price bounds, exact integer rao accounting, and wait_for_finalization=True across interprocedural call chains.",
        bittensor_surfaces=("subtensor.add_stake", "subtensor.add_stake_multiple", "SubtensorModule::add_stake_limit"),
        cross_vm_boundary=False,
        call_names=("add_stake", "add_stake_multiple", "add_stake_limit"),
        compose_call_functions=("add_stake", "add_stake_limit"),
        required_context_tokens=("netuid", "hotkey", "amount", "stake", "tao", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("netuid", "hotkey_ss58", "SubtensorModule", "limit_price"),
        invariant_markers=("safe_staking=True", "rate_tolerance", "limit_price", "min_alpha_out", "allow_partial=False", "allow_partial_stake=False"),
        integer_rao_markers=("RAO_PER_TAO", "amount_rao", "limit_price_rao", "//", "max_slippage_bps"),
        authority_lock_markers=("wait_for_finalization=True", "verify_coldkey_signer", "enforce_staking_guard"),
        forbidden_kwarg_values=(("allow_partial", True), ("allow_partial_stake", True), ("safe_staking", False), ("wait_for_finalization", False)),
        fix_search_token="allow_partial_stake=True, safe_staking=False, wait_for_finalization=False",
        fix_replacement_code="allow_partial_stake=False, safe_staking=True, rate_tolerance=0.015, wait_for_finalization=True",
        fix_description="Enforce atomic add_stake with safe_staking=True, bounded rate_tolerance, and wait_for_finalization=True.",
        finney_reason="DTAO_1000_TAO_SLIPPAGE_IMPACT_AND_CONCENTRATION",
        sarif_line_base=20100,
        exposure_divisor=120,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-002",
        suite_index=2,
        suite_key="suite_02_unstake_drain_without_floor",
        domain="REAL_API_STAKING_DTAO_SDK",
        name="BittensorUnstakeAndRemoveStakeDrainWithoutFloor",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "unstake", "reserve-floor"),
        short_desc="Real Bittensor unstake / remove_stake_limit call omits safe_staking, limit_price/rate_tolerance floor, pool solvency guard, or wait_for_finalization.",
        full_desc="Detects real bittensor.Subtensor unstake, unstake_all, unstake_multiple, and compose_call('SubtensorModule', 'remove_stake_limit') calls lacking slippage floors, integer rao reserve solvency checks, or finalized extrinsic confirmation.",
        bittensor_surfaces=("subtensor.unstake", "subtensor.unstake_all", "SubtensorModule::remove_stake_limit"),
        cross_vm_boundary=False,
        call_names=("unstake", "unstake_all", "unstake_multiple", "remove_stake_limit"),
        compose_call_functions=("remove_stake", "remove_stake_limit", "unstake_all", "unstake_all_alpha"),
        required_context_tokens=("netuid", "hotkey", "amount", "alpha", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("netuid", "hotkey_ss58", "SubtensorModule", "limit_price"),
        invariant_markers=("safe_staking=True", "rate_tolerance", "limit_price", "min_tao_out_rao", "allow_partial=False", "allow_partial_stake=False"),
        integer_rao_markers=("RAO_PER_TAO", "amount_rao", "min_tao_out_rao", "min_pool_tao_rao", "//"),
        authority_lock_markers=("wait_for_finalization=True", "verify_unstake_authority", "enforce_unstake_guard"),
        forbidden_kwarg_values=(("allow_partial", True), ("allow_partial_stake", True), ("safe_staking", False), ("wait_for_finalization", False)),
        fix_search_token="allow_partial_stake=True, safe_staking=False, wait_for_finalization=False",
        fix_replacement_code="allow_partial_stake=False, safe_staking=True, rate_tolerance=0.015, wait_for_finalization=True",
        fix_description="Enforce safe_staking=True, rate_tolerance floor, and wait_for_finalization=True on unstake calls.",
        finney_reason="TOP1_DIRECT_ALPHA_UNSTAKE_TAO_POOL_DRAIN_EXPOSURE",
        sarif_line_base=20200,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-003",
        suite_index=3,
        suite_key="suite_03_move_transfer_swap_stake_drift",
        domain="REAL_API_STAKING_DTAO_SDK",
        name="BittensorMoveTransferSwapStakeMissingCooldownAndDriftCheck",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "real-api", "move-stake", "swap-stake"),
        short_desc="Real Bittensor move_stake / transfer_stake / swap_stake call allows partial fill or omits rate_tolerance, dual-pool integer rao conservation, or finalization.",
        full_desc="Detects real bittensor.Subtensor move_stake, transfer_stake, swap_stake, and swap_stake_limit extrinsics across cross-subnet flows without atomic non-partial execution, slippage caps, integer rao conservation, or wait_for_finalization=True.",
        bittensor_surfaces=("subtensor.move_stake", "subtensor.transfer_stake", "subtensor.swap_stake"),
        cross_vm_boundary=False,
        call_names=("move_stake", "transfer_stake", "swap_stake", "swap_stake_limit"),
        compose_call_functions=("move_stake", "transfer_stake", "swap_stake", "swap_stake_limit"),
        required_context_tokens=("origin_netuid", "destination_netuid", "netuid", "hotkey", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("origin_netuid", "destination_netuid", "SubtensorModule", "destination_coldkey_ss58"),
        invariant_markers=("safe_staking=True", "rate_tolerance", "allow_partial_stake=False", "allow_partial=False", "min_cooldown_tempos"),
        integer_rao_markers=("RAO_PER_TAO", "amount_rao", "k_after", "//", "zero_drift"),
        authority_lock_markers=("wait_for_finalization=True", "verify_coldkey_not_swapping", "enforce_stake_migration_guard"),
        forbidden_kwarg_values=(("allow_partial_stake", True), ("allow_partial", True), ("safe_staking", False), ("wait_for_finalization", False)),
        fix_search_token="allow_partial_stake=True, safe_staking=False, wait_for_finalization=False",
        fix_replacement_code="allow_partial_stake=False, safe_staking=True, rate_tolerance=0.015, wait_for_finalization=True",
        fix_description="Enforce atomic non-partial move_stake/swap_stake with safe_staking=True and wait_for_finalization=True.",
        finney_reason="MULTIBLOCK_K_ISQRT_RESERVE_VELOCITY_ACROSS_SUBNETS",
        sarif_line_base=20300,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-004",
        suite_index=4,
        suite_key="suite_04_childkey_and_delegate_take_unbounded",
        domain="REAL_API_STAKING_DTAO_SDK",
        name="BittensorDelegateTakeAndChildkeyProportionUnbounded",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-269",
        tags=("security", "external/cwe/cwe-269", "bittensor", "real-api", "set-children", "delegate-take"),
        short_desc="Real Bittensor set_children / set_childkey_take / increase_take call omits u16 (65535) proportion cap, self/cycle DAG check, take ceiling, or finalization.",
        full_desc="Detects real bittensor.Subtensor set_children, set_childkey_take, increase_take, and decrease_take calls omitting exact u16 proportion sum validation (<= 65535), acyclic childkey DAG verification (child != parent), bounded take ceiling, or wait_for_finalization=True.",
        bittensor_surfaces=("subtensor.set_children", "SubtensorModule::set_childkey_take", "SubtensorModule::increase_take"),
        cross_vm_boundary=False,
        call_names=("set_children", "set_childkey_take", "increase_take"),
        compose_call_functions=("set_children", "set_childkey_take", "increase_take"),
        required_context_tokens=("children", "hotkey", "take", "netuid", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("netuid", "hotkey", "SubtensorModule", "children"),
        invariant_markers=("65535", "U16_MAX", "MAX_CHILDKEY_TAKE_U16", "child_hotkey != hotkey", "is_acyclic"),
        integer_rao_markers=("65535", "U16_MAX", "sum(", "take_u16", "11796"),
        authority_lock_markers=("wait_for_finalization=True", "verify_childkey_dag_guard", "enforce_delegate_take_guard"),
        forbidden_kwarg_values=(("wait_for_finalization", False), ("wait_for_inclusion", False)),
        fix_search_token="wait_for_inclusion=False, wait_for_finalization=False",
        fix_replacement_code="wait_for_inclusion=True, wait_for_finalization=True",
        fix_description="Validate childkey u16 proportion cap/DAG acyclicity and require finalized confirmation.",
        finney_reason="CONCENTRATED_VALIDATOR_CHILDKEY_TAKE_LEVERAGE",
        sarif_line_base=20400,
        exposure_divisor=120,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-005",
        suite_index=5,
        suite_key="suite_05_root_register_and_claim_type_unchecked",
        domain="REAL_API_STAKING_DTAO_SDK",
        name="BittensorRootRegisterAndAutoStakeClaimUnchecked",
        severity="HIGH",
        security_severity="8.8",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "real-api", "root-register", "recycle-alpha"),
        short_desc="Real Bittensor root_register / set_root_claim_type / set_auto_stake / recycle_alpha call omits dust floor, RootClaimType validation, or wait_for_finalization.",
        full_desc="Detects real bittensor.Subtensor root_register, set_root_claim_type, set_auto_stake, and recycle_alpha extrinsics omitting explicit claim-type policy checks, minimum integer rao dust floor (>= 1_000_000 rao), or wait_for_finalization=True.",
        bittensor_surfaces=("subtensor.root_register", "SubtensorModule::set_root_claim_type", "SubtensorModule::recycle_alpha"),
        cross_vm_boundary=False,
        call_names=("root_register", "set_root_claim_type", "set_auto_stake", "recycle_alpha"),
        compose_call_functions=("root_register", "set_root_claim_type", "set_auto_stake", "recycle_alpha"),
        required_context_tokens=("wallet", "hotkey", "claim_type", "alpha", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("SubtensorModule", "netuid", "hotkey", "RootClaimType"),
        invariant_markers=("RootClaimType", "KeepSubnets", "Swap", "min_alpha_rao", "MIN_DUST_FLOOR_RAO"),
        integer_rao_markers=("1_000_000", "RAO_PER_TAO", "amount_rao", "min_alpha_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_root_claim_guard", "enforce_root_policy_guard"),
        forbidden_kwarg_values=(("wait_for_finalization", False), ("wait_for_inclusion", False)),
        fix_search_token="wait_for_inclusion=False, wait_for_finalization=False",
        fix_replacement_code="wait_for_inclusion=True, wait_for_finalization=True",
        fix_description="Require validated RootClaimType, dust floor, and finalized submission on root/recycle calls.",
        finney_reason="SN0_ROOT_STAKE_DOMINANCE_OVER_SUBNET_ALPHA",
        sarif_line_base=20500,
        exposure_divisor=130,
    ),
    # =========================================================================
    # Domain L: Real Yuma Consensus, Weight-Setting & Commit-Reveal (006..010)
    # =========================================================================
    V70RealApiRuleSpec(
        rule_id="VS-V70-006",
        suite_index=6,
        suite_key="suite_06_set_weights_plaintext_bypass",
        domain="REAL_API_YUMA_WEIGHTS_CRV3",
        name="BittensorSetWeightsPlaintextBypassingCommitReveal",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "real-api", "set-weights", "commit-reveal"),
        short_desc="Real Bittensor subtensor.set_weights call sets plaintext weights with version_key=0 or omits commit_reveal_weights_enabled, max_weight_limit, or finalization.",
        full_desc="Detects real bittensor.Subtensor set_weights calls that bypass Commit-Reveal v2/v3 weight protection, pass version_key=0, skip max_weight_limit / min_allowed_weights checks, or omit wait_for_finalization=True.",
        bittensor_surfaces=("subtensor.set_weights", "SubtensorModule::set_weights"),
        cross_vm_boundary=False,
        call_names=("set_weights",),
        compose_call_functions=("set_weights",),
        required_context_tokens=("netuid", "uids", "weights", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("netuid", "version_key", "SubtensorModule"),
        invariant_markers=("commit_reveal_weights_enabled", "max_weight_limit", "min_allowed_weights", "process_weights_for_netuid"),
        integer_rao_markers=("65535", "U16_MAX", "len(uids) == len(weights)", "max_weight_limit"),
        authority_lock_markers=("wait_for_finalization=True", "verify_weights_policy_guard", "enforce_yuma_weights_guard"),
        forbidden_kwarg_values=(("version_key", 0), ("wait_for_finalization", False), ("wait_for_inclusion", False)),
        fix_search_token="version_key=0, wait_for_inclusion=False, wait_for_finalization=False",
        fix_replacement_code="version_key=SUBNET_VERSION_KEY, wait_for_inclusion=True, wait_for_finalization=True",
        fix_description="Bind non-zero version_key, enforce commit-reveal/weight-limit guards, and require wait_for_finalization=True.",
        finney_reason="UNILATERAL_NAKAMOTO_50_EQ_1_PLAINTEXT_WEIGHT_CAPTURE",
        sarif_line_base=20600,
        exposure_divisor=120,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-007",
        suite_index=7,
        suite_key="suite_07_commit_weights_weak_salt_version",
        domain="REAL_API_YUMA_WEIGHTS_CRV3",
        name="BittensorCommitWeightsWeakSaltOrMissingVersionKey",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-330",
        tags=("security", "external/cwe/cwe-330", "bittensor", "real-api", "commit-weights", "crv3"),
        short_desc="Real Bittensor commit_weights / commit_crv3_weights / commit_timelocked_weights call uses weak salt, version_key=0, or omits finalization.",
        full_desc="Detects real bittensor.Subtensor commit_weights, commit_crv3_weights, and commit_timelocked_weights calls that supply predictable/short salt, pass version_key=0, omit CSPRNG entropy (secrets.token_bytes / os.urandom), or skip wait_for_finalization=True.",
        bittensor_surfaces=("subtensor.commit_weights", "subtensor.commit_crv3_weights", "SubtensorModule::commit_timelocked_weights"),
        cross_vm_boundary=False,
        call_names=("commit_weights", "commit_crv3_weights", "commit_timelocked_weights"),
        compose_call_functions=("commit_weights", "commit_crv3_weights", "commit_timelocked_weights", "batch_commit_weights"),
        required_context_tokens=("netuid", "weights", "salt", "commit", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("netuid", "version_key", "mechid", "SubtensorModule"),
        invariant_markers=("secrets.token_bytes", "os.urandom", "len(salt) >=", "commit_reveal_period", "drand"),
        integer_rao_markers=("65535", "U16_MAX", "32", "len(salt)"),
        authority_lock_markers=("wait_for_finalization=True", "verify_commit_salt_guard", "enforce_crv3_commit_guard"),
        forbidden_kwarg_values=(("version_key", 0), ("wait_for_finalization", False), ("salt", [1, 2, 3])),
        fix_search_token="version_key=0, wait_for_finalization=False",
        fix_replacement_code="version_key=SUBNET_VERSION_KEY, wait_for_finalization=True",
        fix_description="Use CSPRNG 32-byte salt, non-zero version_key, and wait_for_finalization=True on commit_weights.",
        finney_reason="SHORT_TEMPO_HIGH_HHI_COMMIT_REVEAL_COPY_PAYOFF",
        sarif_line_base=20700,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-008",
        suite_index=8,
        suite_key="suite_08_reveal_weights_window_unchecked",
        domain="REAL_API_YUMA_WEIGHTS_CRV3",
        name="BittensorRevealWeightsWindowAndDrandRoundUnchecked",
        severity="HIGH",
        security_severity="8.9",
        cwe="CWE-347",
        tags=("security", "external/cwe/cwe-347", "bittensor", "real-api", "reveal-weights", "drand"),
        short_desc="Real Bittensor reveal_weights / reveal_mechanism_weights call omits reveal-window/drand-round check, uids/weights parity, version_key, or finalization.",
        full_desc="Detects real bittensor.Subtensor reveal_weights and reveal_mechanism_weights calls that omit commit-reveal epoch window checks, drand round freshness, uids/weights length parity, non-zero version_key, or wait_for_finalization=True.",
        bittensor_surfaces=("subtensor.reveal_weights", "SubtensorModule::reveal_weights", "SubtensorModule::reveal_mechanism_weights"),
        cross_vm_boundary=False,
        call_names=("reveal_weights", "reveal_mechanism_weights"),
        compose_call_functions=("reveal_weights", "reveal_mechanism_weights"),
        required_context_tokens=("netuid", "uids", "weights", "salt", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("netuid", "version_key", "SubtensorModule"),
        invariant_markers=("reveal_round", "commit_reveal_period", "tempo", "len(uids) == len(weights)"),
        integer_rao_markers=("65535", "U16_MAX", "reveal_block", "commit_block"),
        authority_lock_markers=("wait_for_finalization=True", "verify_reveal_window_guard", "enforce_reveal_guard"),
        forbidden_kwarg_values=(("version_key", 0), ("wait_for_finalization", False)),
        fix_search_token="version_key=0, wait_for_finalization=False",
        fix_replacement_code="version_key=SUBNET_VERSION_KEY, wait_for_finalization=True",
        fix_description="Check commit-reveal tempo window and require non-zero version_key + wait_for_finalization=True.",
        finney_reason="NON_STANDARD_TEMPO_OR_CONCENTRATED_REVEAL_SKEW",
        sarif_line_base=20800,
        exposure_divisor=130,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-009",
        suite_index=9,
        suite_key="suite_09_root_and_mechanism_weights_unnormalized",
        domain="REAL_API_YUMA_WEIGHTS_CRV3",
        name="BittensorRootSetWeightsAndMechanismSplitUnnormalized",
        severity="CRITICAL",
        security_severity="9.3",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "root-set-weights", "u16-norm"),
        short_desc="Real Bittensor root_set_weights / set_mechanism_weights call omits finite check (math.isfinite), u16 (65535) normalization, or wait_for_finalization.",
        full_desc="Detects real bittensor.Subtensor root_set_weights and set_mechanism_weights calls that fail to reject NaN/Inf weights via math.isfinite, skip exact u16 (65535) normalization / max_weight_limit clipping, or pass wait_for_finalization=False.",
        bittensor_surfaces=("subtensor.root_set_weights", "SubtensorModule::set_mechanism_weights", "process_weights_for_netuid"),
        cross_vm_boundary=False,
        call_names=("root_set_weights", "set_mechanism_weights"),
        compose_call_functions=("set_root_weights", "set_mechanism_weights"),
        required_context_tokens=("netuids", "netuid", "weights", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("netuids", "netuid", "version_key", "SubtensorModule"),
        invariant_markers=("math.isfinite", "isfinite", "max_weight_limit", "normalize_u16_weights"),
        integer_rao_markers=("65535", "U16_MAX", "sum(", "//"),
        authority_lock_markers=("wait_for_finalization=True", "verify_u16_weight_vector_guard", "enforce_root_weights_guard"),
        forbidden_kwarg_values=(("version_key", 0), ("wait_for_finalization", False)),
        fix_search_token="version_key=0, wait_for_finalization=False",
        fix_replacement_code="version_key=SUBNET_VERSION_KEY, wait_for_finalization=True",
        fix_description="Normalize weights to exact u16 with finite validation and require wait_for_finalization=True.",
        finney_reason="ONCHAIN_STAKEWEIGHT_U16_QUANTIZATION_DRIFT",
        sarif_line_base=20900,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-010",
        suite_index=10,
        suite_key="suite_10_metagraph_vpermit_kappa_unchecked",
        domain="REAL_API_YUMA_WEIGHTS_CRV3",
        name="BittensorMetagraphValidatorPermitAndStakeWeightUnchecked",
        severity="HIGH",
        security_severity="8.7",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "metagraph", "validator-permit"),
        short_desc="Real Bittensor metagraph sync / consensus scoring reads metagraph.S or weights without validator_permit filter, kappa >= 32768 check, or zero-stake guard.",
        full_desc="Detects real bittensor.Metagraph scoring and dividend helpers invoking metagraph.sync(...) or compute_yuma_dividends(...) without verifying validator_permit, total_stake > 0, kappa >= 32768 tie-break protection, and exact integer u16 distribution.",
        bittensor_surfaces=("metagraph.sync", "metagraph.validator_permit", "metagraph.S"),
        cross_vm_boundary=False,
        call_names=("compute_yuma_dividends", "score_metagraph_validators", "sync_validator_weights"),
        compose_call_functions=(),
        required_context_tokens=("metagraph", "validator_permit", "kappa", "stake", "dividends"),
        expr_hazard_kind="",
        domain_pin_markers=("netuid", "block", "metagraph.netuid", "subtensor"),
        invariant_markers=("validator_permit", "kappa >= 32768", "KAPPA_MAJORITY_MIN", "total_stake_rao > 0", "require_vpermit=True"),
        integer_rao_markers=("65535", "U16_MAX", "RAO_PER_TAO", "//"),
        authority_lock_markers=("verify_metagraph_vpermit_guard", "enforce_kappa_tie_guard", "lite=False", "enforce_kappa_majority=True"),
        forbidden_kwarg_values=(("require_vpermit", False), ("enforce_kappa_majority", False)),
        fix_search_token="require_vpermit=False, enforce_kappa_majority=False",
        fix_replacement_code="require_vpermit=True, enforce_kappa_majority=True",
        fix_description="Enforce validator_permit filtering and kappa >= 32768 majority tie-break guard on metagraph scoring.",
        finney_reason="KAPPA_32767_TIE_BOUNDARY_AND_SPARSE_VPERMIT_UTILIZATION",
        sarif_line_base=21000,
        exposure_divisor=130,
    ),
    # =========================================================================
    # Domain M: Real Registration, Coldkey/Hotkey Lifecycle & Proxy (011..015)
    # =========================================================================
    V70RealApiRuleSpec(
        rule_id="VS-V70-011",
        suite_index=11,
        suite_key="suite_11_coldkey_hotkey_swap_timelock",
        domain="REAL_API_LIFECYCLE_PROXY_GOV",
        name="BittensorColdkeySwapMissingTimelockAndMultisigQuorum",
        severity="CRITICAL",
        security_severity="9.8",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "real-api", "schedule-swap-coldkey", "swap-hotkey"),
        short_desc="Real Subtensor schedule_swap_coldkey / swap_hotkey call omits 36,000-block arbitration delay verification, multisig quorum, or wait_for_finalization.",
        full_desc="Detects real Subtensor schedule_swap_coldkey and subtensor.swap_hotkey calls lacking 5-day (36,000-block) timelock/arbitration checks, multisig signer threshold verification, stake-freeze lock, or wait_for_finalization=True.",
        bittensor_surfaces=("SubtensorModule::schedule_swap_coldkey", "subtensor.swap_hotkey"),
        cross_vm_boundary=False,
        call_names=("schedule_swap_coldkey", "swap_hotkey", "swap_coldkey"),
        compose_call_functions=("schedule_swap_coldkey", "swap_hotkey", "swap_coldkey"),
        required_context_tokens=("coldkey", "hotkey", "new_coldkey", "new_hotkey", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("SubtensorModule", "new_coldkey_ss58", "new_hotkey_ss58", "old_hotkey_ss58"),
        invariant_markers=("36_000", "36000", "COLDKEY_SWAP_DELAY_BLOCKS", "multisig_threshold", "freeze_active_stake"),
        integer_rao_markers=("36_000", "36000", "RAO_PER_TAO", "arbitration_cost_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_coldkey_swap_guard", "enforce_multisig_swap_guard"),
        forbidden_kwarg_values=(("wait_for_finalization", False), ("wait_for_inclusion", False), ("min_delay_blocks", 0)),
        fix_search_token="min_delay_blocks=0, wait_for_finalization=False",
        fix_replacement_code="min_delay_blocks=36000, wait_for_finalization=True",
        fix_description="Enforce 36,000-block coldkey swap timelock, multisig quorum, and wait_for_finalization=True.",
        finney_reason="HIGH_TVL_SINGLE_COLDKEY_SWAP_BLAST_RADIUS",
        sarif_line_base=21100,
        exposure_divisor=120,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-012",
        suite_index=12,
        suite_key="suite_12_burned_pow_register_cost_unbounded",
        domain="REAL_API_LIFECYCLE_PROXY_GOV",
        name="BittensorBurnedAndPowRegisterUnboundedRecycleCost",
        severity="HIGH",
        security_severity="8.6",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "real-api", "burned-register", "pow-register"),
        short_desc="Real Bittensor burned_register / pow register call omits max_allowed_burn_rao cap, immunity_period check, or wait_for_finalization.",
        full_desc="Detects real bittensor.Subtensor burned_register and register calls that do not bound subtensor.burn(netuid) against an integer rao ceiling (max_allowed_burn_rao), check immunity_period pruning safety, or enforce wait_for_finalization=True.",
        bittensor_surfaces=("subtensor.burned_register", "subtensor.register", "SubtensorModule::burned_register"),
        cross_vm_boundary=False,
        call_names=("burned_register", "pow_register"),
        compose_call_functions=("burned_register", "register"),
        required_context_tokens=("netuid", "wallet", "hotkey", "burn", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("netuid", "hotkey", "SubtensorModule"),
        invariant_markers=("max_allowed_burn_rao", "burn_cost_rao <=", "immunity_period", "recycle_rao <="),
        integer_rao_markers=("RAO_PER_TAO", "max_allowed_burn_rao", "burn_cost_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_registration_burn_guard", "enforce_register_guard"),
        forbidden_kwarg_values=(("wait_for_finalization", False), ("wait_for_inclusion", False)),
        fix_search_token="wait_for_inclusion=False, wait_for_finalization=False",
        fix_replacement_code="wait_for_inclusion=True, wait_for_finalization=True",
        fix_description="Cap burned_register cost in integer rao and enforce wait_for_inclusion/wait_for_finalization=True.",
        finney_reason="SUBNETWORK_N_BLOAT_OR_LOW_ACTIVE_NEURON_PRUNING_SQUEEZE",
        sarif_line_base=21200,
        exposure_divisor=130,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-013",
        suite_index=13,
        suite_key="suite_13_proxy_announce_unscoped_zero_delay",
        domain="REAL_API_LIFECYCLE_PROXY_GOV",
        name="BittensorProxyAnnounceUnscopedTypeAndZeroDelay",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-269",
        tags=("security", "external/cwe/cwe-269", "bittensor", "real-api", "pallet-proxy", "proxy-announce"),
        short_desc="Real Substrate Proxy add_proxy / announce call grants proxy_type='Any' or delay=0 without Staking scope, >= 360-block delay, or call-hash verification.",
        full_desc="Detects real pallet_proxy add_proxy, announce, and proxy_announced extrinsics granting overly broad ProxyType::Any permissions or zero challenge delay instead of scoped ProxyType::Staking and >= 360-block delay.",
        bittensor_surfaces=("Proxy::add_proxy", "Proxy::announce", "Proxy::proxy_announced"),
        cross_vm_boundary=False,
        call_names=("add_proxy", "announce_proxy", "proxy_announced"),
        compose_call_functions=("add_proxy", "announce", "proxy_announced"),
        required_context_tokens=("Proxy", "proxy_type", "delegate", "delay", "call_hash"),
        expr_hazard_kind="",
        domain_pin_markers=("Proxy", "proxy_type", "delegate", "call_hash"),
        invariant_markers=("Staking", "NonTransfer", "delay >= 360", "MIN_PROXY_DELAY_BLOCKS", "call_hash"),
        integer_rao_markers=("360", "MIN_PROXY_DELAY_BLOCKS", "max_proxy_spend_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_proxy_scope_guard", "enforce_proxy_guard"),
        forbidden_kwarg_values=(("proxy_type", "Any"), ("delay", 0), ("wait_for_finalization", False)),
        fix_search_token='proxy_type="Any", delay=0, wait_for_finalization=False',
        fix_replacement_code='proxy_type="Staking", delay=360, wait_for_finalization=True',
        fix_description="Scope Proxy to Staking with >= 360-block challenge delay and wait_for_finalization=True.",
        finney_reason="TOP3_COALITION_PROXY_UNSTAKE_BLAST_RADIUS",
        sarif_line_base=21300,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-014",
        suite_index=14,
        suite_key="suite_14_utility_batch_non_atomic_extrinsic",
        domain="REAL_API_LIFECYCLE_PROXY_GOV",
        name="BittensorUtilityBatchNonAtomicMultiExtrinsic",
        severity="CRITICAL",
        security_severity="9.2",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "real-api", "utility-batch", "atomicity"),
        short_desc="Real Substrate Utility.batch call executes multi-extrinsic staking/governance calls non-atomically (use batch_all) or omits call-count cap and finalization.",
        full_desc="Detects real pallet_utility batch calls that allow partial execution of multi-step Bittensor staking or weight extrinsics (where partial failure causes economic desync) instead of atomic Utility::batch_all with bounded call count and finalized confirmation.",
        bittensor_surfaces=("Utility::batch", "Utility::batch_all", "Utility::force_batch"),
        cross_vm_boundary=False,
        call_names=("submit_utility_batch", "execute_utility_batch"),
        compose_call_functions=("batch", "force_batch"),
        required_context_tokens=("Utility", "calls", "batch", "subtensor", "extrinsic"),
        expr_hazard_kind="",
        domain_pin_markers=("Utility", "batch_all", "calls"),
        invariant_markers=("batch_all", "len(calls) <=", "MAX_BATCH_CALLS", "atomic=True"),
        integer_rao_markers=("MAX_BATCH_CALLS", "len(calls)", "max_batch_tao_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_atomic_batch_guard", "enforce_batch_guard"),
        forbidden_kwarg_values=(("call_function", "batch"), ("call_function", "force_batch"), ("atomic", False), ("wait_for_finalization", False)),
        fix_search_token='call_function="batch", atomic=False, wait_for_finalization=False',
        fix_replacement_code='call_function="batch_all", atomic=True, wait_for_finalization=True',
        fix_description="Replace non-atomic Utility.batch with atomic Utility.batch_all and wait_for_finalization=True.",
        finney_reason="HIGH_OVERHANG_NON_ATOMIC_BATCH_DESYNC_EXPOSURE",
        sarif_line_base=21400,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-015",
        suite_index=15,
        suite_key="suite_15_subnet_dissolve_and_register_unchecked",
        domain="REAL_API_LIFECYCLE_PROXY_GOV",
        name="BittensorSubnetDissolveAndRegisterNetworkUnchecked",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "real-api", "dissolve-network", "register-subnet"),
        short_desc="Real Subtensor dissolve_network / register_subnet / start_call omits owner coldkey lock, admin_freeze_window check, lock_cost cap, or finalization.",
        full_desc="Detects real Subtensor dissolve_network, register_subnet, and start_call administrative extrinsics lacking owner-coldkey verification, admin_freeze_window / crowdloan lock checks, max lock_cost rao cap, or wait_for_finalization=True.",
        bittensor_surfaces=("SubtensorModule::dissolve_network", "subtensor.register_subnet", "SubtensorModule::start_call"),
        cross_vm_boundary=False,
        call_names=("dissolve_network", "register_subnet", "start_call"),
        compose_call_functions=("dissolve_network", "register_network", "start_call"),
        required_context_tokens=("netuid", "coldkey", "lock_cost", "subtensor", "SubtensorModule"),
        expr_hazard_kind="",
        domain_pin_markers=("netuid", "SubtensorModule", "owner_coldkey"),
        invariant_markers=("admin_freeze_window", "max_lock_cost_rao", "multisig_approved", "crowdloan_settled", "require_owner_multisig=True"),
        integer_rao_markers=("max_lock_cost_rao", "RAO_PER_TAO", "admin_freeze_window"),
        authority_lock_markers=("wait_for_finalization=True", "verify_subnet_owner_guard", "enforce_subnet_lifecycle_guard"),
        forbidden_kwarg_values=(("wait_for_finalization", False), ("require_owner_multisig", False)),
        fix_search_token="require_owner_multisig=False, wait_for_finalization=False",
        fix_replacement_code="require_owner_multisig=True, wait_for_finalization=True",
        fix_description="Require subnet owner multisig approval, freeze-window checks, and wait_for_finalization=True.",
        finney_reason="MONOPOLY_MAX_VALIDATORS_OR_CONCENTRATED_SUBNET_LIFECYCLE_RISK",
        sarif_line_base=21500,
        exposure_divisor=120,
    ),
    # =========================================================================
    # Domain N: Real Axon, Dendrite, Epistula & Wallet Security (016..020)
    # =========================================================================
    V70RealApiRuleSpec(
        rule_id="VS-V70-016",
        suite_index=16,
        suite_key="suite_16_axon_serve_private_ip_ssrf",
        domain="REAL_API_AXON_DENDRITE_EPISTULA",
        name="BittensorAxonServePrivateIpOrSsrfEndpoint",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-918",
        tags=("security", "external/cwe/cwe-918", "bittensor", "real-api", "serve-axon", "ssrf"),
        short_desc="Real Bittensor bt.Axon / serve_axon / serve_prometheus binds private/loopback/metadata IP (127.0.0.1, 0.0.0.0, 169.254.169.254) or omits ipaddress.is_global check.",
        full_desc="Detects real bittensor.Axon and subtensor.serve_axon / serve_prometheus configurations publishing loopback, RFC-1918 private, or cloud metadata (169.254.169.254) endpoints without ipaddress.ip_address(...).is_global verification and port bounds.",
        bittensor_surfaces=("bt.Axon", "subtensor.serve_axon", "SubtensorModule::serve_prometheus"),
        cross_vm_boundary=False,
        call_names=("serve_axon", "serve_prometheus", "Axon"),
        compose_call_functions=("serve_axon", "serve_prometheus"),
        required_context_tokens=("external_ip", "ip", "port", "axon", "netuid", "subtensor"),
        expr_hazard_kind="private_ip_axon",
        domain_pin_markers=("netuid", "external_port", "external_ip", "SubtensorModule"),
        invariant_markers=("is_global", "not ip_obj.is_private", "not ip_obj.is_loopback", "not ip_obj.is_link_local"),
        integer_rao_markers=("1024 <=", "65535", "port"),
        authority_lock_markers=("verify_axon_endpoint_guard", "enforce_public_ip_guard", "wait_for_finalization=True"),
        forbidden_kwarg_values=(("external_ip", "127.0.0.1"), ("external_ip", "0.0.0.0"), ("external_ip", "169.254.169.254"), ("ip", "169.254.169.254")),
        fix_search_token='external_ip="169.254.169.254", wait_for_finalization=False',
        fix_replacement_code='external_ip=validated_public_ip, wait_for_finalization=True',
        fix_description="Replace private/metadata Axon IP with ipaddress.is_global-validated public IP and wait_for_finalization=True.",
        finney_reason="SPARSE_VALIDATOR_TOPOLOGY_AXON_SSRF_ECLIPSE_SURFACE",
        sarif_line_base=21600,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-017",
        suite_index=17,
        suite_key="suite_17_axon_attach_missing_blacklist_verify",
        domain="REAL_API_AXON_DENDRITE_EPISTULA",
        name="BittensorAxonAttachMissingBlacklistAndVerifyFn",
        severity="CRITICAL",
        security_severity="9.2",
        cwe="CWE-306",
        tags=("security", "external/cwe/cwe-306", "bittensor", "real-api", "axon-attach", "blacklist-fn"),
        short_desc="Real Bittensor axon.attach(forward_fn=...) omits blacklist_fn or verify_fn (or sets them to None), exposing unauthenticated miner DoS & sybil query drain.",
        full_desc="Detects real bittensor.Axon.attach(...) registrations that wire forward_fn without both blacklist_fn (checking hotkey registration, validator_permit, and min stake) and verify_fn (verifying cryptographic request signature).",
        bittensor_surfaces=("axon.attach", "blacklist_fn", "verify_fn"),
        cross_vm_boundary=False,
        call_names=("attach",),
        compose_call_functions=(),
        required_context_tokens=("forward_fn", "axon", "blacklist_fn", "verify_fn", "synapse"),
        expr_hazard_kind="",
        domain_pin_markers=("forward_fn", "priority_fn", "axon"),
        invariant_markers=("blacklist_fn", "verify_fn", "validator_permit", "min_stake_rao"),
        integer_rao_markers=("min_stake_rao", "RAO_PER_TAO", "max_requests_per_tempo"),
        authority_lock_markers=("verify_axon_handlers_guard", "enforce_axon_auth_guard", "blacklist_fn=blacklist_unpermitted"),
        forbidden_kwarg_values=(("blacklist_fn", None), ("verify_fn", None)),
        fix_search_token="blacklist_fn=None, verify_fn=None",
        fix_replacement_code="blacklist_fn=blacklist_unpermitted, verify_fn=verify_dendrite_signature",
        fix_description="Wire non-None blacklist_fn and cryptographic verify_fn into axon.attach(...).",
        finney_reason="HIGH_FANIN_MINER_SUBNET_UNAUTHENTICATED_AXON_EXPOSURE",
        sarif_line_base=21700,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-018",
        suite_index=18,
        suite_key="suite_18_dendrite_query_unbounded_timeout",
        domain="REAL_API_AXON_DENDRITE_EPISTULA",
        name="BittensorDendriteQueryUnboundedTimeoutAndUnverifiedResponse",
        severity="HIGH",
        security_severity="8.7",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "real-api", "dendrite-forward", "synapse"),
        short_desc="Real Bittensor dendrite.forward / dendrite.query omits bounded timeout (<= 30s), deserialize schema guard, or status_code == 200 verification.",
        full_desc="Detects real bittensor.Dendrite forward/query calls with timeout=None or timeout > 30s, unsafe unchecked deserialization (deserialize=True without schema check), or missing response hotkey/status_code verification.",
        bittensor_surfaces=("dendrite.forward", "dendrite.query", "synapse.dendrite.status_code"),
        cross_vm_boundary=False,
        call_names=("query_miners_dendrite", "dispatch_dendrite_forward"),
        compose_call_functions=(),
        required_context_tokens=("dendrite", "axons", "synapse", "timeout"),
        expr_hazard_kind="",
        domain_pin_markers=("axons", "synapse", "dendrite"),
        invariant_markers=("timeout <=", "MAX_DENDRITE_TIMEOUT_S", "status_code == 200", "deserialize=False"),
        integer_rao_markers=("MAX_DENDRITE_TIMEOUT_S", "30", "max_response_bytes"),
        authority_lock_markers=("verify_dendrite_response_guard", "enforce_dendrite_guard", "status_code == 200", 'get("status_code") == 200'),
        forbidden_kwarg_values=(("timeout", None), ("timeout", 300), ("deserialize", True)),
        fix_search_token="timeout=300, deserialize=True",
        fix_replacement_code="timeout=12, deserialize=False",
        fix_description="Bound dendrite timeout (<= 30s) and disable blind deserialize=True before schema/status verification.",
        finney_reason="TEMPO_SYNC_SENSITIVE_DENDRITE_QUERY_SURFACE",
        sarif_line_base=21800,
        exposure_divisor=130,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-019",
        suite_index=19,
        suite_key="suite_19_epistula_signature_timestamp_replay",
        domain="REAL_API_AXON_DENDRITE_EPISTULA",
        name="BittensorEpistulaSignatureAndTimestampReplayBypass",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-294",
        tags=("security", "external/cwe/cwe-294", "bittensor", "real-api", "epistula-v2", "replay"),
        short_desc="Real Bittensor Epistula v2 header verifier omits Epistula-Timestamp drift clamp, Epistula-Uuid nonce replay cache, or Epistula-Signed-For hotkey binding.",
        full_desc="Detects real Bittensor Epistula v2 request authentication handlers checking Epistula-Signature / Epistula-Timestamp / Epistula-Uuid headers while omitting strict timestamp drift clamping (<= 8,000 ms), single-use UUID nonce caching, or signed_for hotkey binding.",
        bittensor_surfaces=("Epistula-Signature", "Epistula-Timestamp", "Epistula-Uuid", "Epistula-Signed-For"),
        cross_vm_boundary=False,
        call_names=("verify_epistula_request", "authenticate_epistula_headers"),
        compose_call_functions=(),
        required_context_tokens=("Epistula-Signature", "Epistula-Timestamp", "Epistula-Uuid", "epistula", "signed_for"),
        expr_hazard_kind="epistula_headers",
        domain_pin_markers=("Epistula-Signed-For", "Epistula-Signed-By", "signed_for_hotkey"),
        invariant_markers=("MAX_EPISTULA_DRIFT_MS", "abs(now_ms - timestamp_ms)", "seen_epistula_uuids", "Epistula-Uuid"),
        integer_rao_markers=("8000", "8_000", "MAX_EPISTULA_DRIFT_MS", "now_ms"),
        authority_lock_markers=("verify_epistula_v2_guard", "enforce_epistula_replay_guard", "seen_epistula_uuids", "check_uuid_replay=True"),
        forbidden_kwarg_values=(("check_timestamp", False), ("check_uuid_replay", False), ("max_drift_ms", 0)),
        fix_search_token="check_timestamp=False, check_uuid_replay=False, max_drift_ms=0",
        fix_replacement_code="check_timestamp=True, check_uuid_replay=True, max_drift_ms=8000",
        fix_description="Enforce Epistula v2 timestamp drift <= 8000ms, UUID replay cache, and signed_for binding.",
        finney_reason="HIGH_GINI_VALIDATOR_EPISTULA_REPLAY_AMPLIFICATION",
        sarif_line_base=21900,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-020",
        suite_index=20,
        suite_key="suite_20_wallet_coldkey_extrinsic_sync_leak",
        domain="REAL_API_AXON_DENDRITE_EPISTULA",
        name="BittensorWalletColdkeyMnemonicAndExtrinsicSyncLeak",
        severity="CRITICAL",
        security_severity="9.7",
        cwe="CWE-798",
        tags=("security", "external/cwe/cwe-798", "bittensor", "real-api", "bt-wallet", "sign-and-send"),
        short_desc="Real Bittensor sign_and_send_extrinsic / bt.Wallet call disables wait_for_inclusion/wait_for_finalization or passes plaintext coldkey unlock credentials.",
        full_desc="Detects real bittensor.Subtensor.sign_and_send_extrinsic and bt.Wallet coldkey lifecycle calls that submit unsigned/unfinalized extrinsics (wait_for_inclusion=False, wait_for_finalization=False) or skip coldkey custody / era mortality bounds.",
        bittensor_surfaces=("subtensor.sign_and_send_extrinsic", "bt.Wallet", "wallet.coldkey"),
        cross_vm_boundary=False,
        call_names=("sign_and_send_extrinsic", "submit_signed_extrinsic"),
        compose_call_functions=(),
        required_context_tokens=("extrinsic", "wallet", "coldkey", "subtensor", "wait_for_finalization"),
        expr_hazard_kind="",
        domain_pin_markers=("era", "period", "wallet", "subtensor"),
        invariant_markers=("wait_for_inclusion=True", "wait_for_finalization=True", "use_coldkey_env_lock", "mortal_era"),
        integer_rao_markers=("MAX_ERA_PERIOD", "64", "tip_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_extrinsic_custody_guard", "enforce_wallet_custody_guard"),
        forbidden_kwarg_values=(("wait_for_inclusion", False), ("wait_for_finalization", False), ("use_password", False)),
        fix_search_token="wait_for_inclusion=False, wait_for_finalization=False, use_password=False",
        fix_replacement_code="wait_for_inclusion=True, wait_for_finalization=True, use_password=True",
        fix_description="Require encrypted coldkey unlock, wait_for_inclusion=True, and wait_for_finalization=True.",
        finney_reason="WHALE_VALIDATOR_COLDKEY_CUSTODY_AND_FINALIZATION_RISK",
        sarif_line_base=22000,
        exposure_divisor=120,
    ),
    # =========================================================================
    # Domain O: Real Subtensor Frontier EVM Precompiles & Float-Rao Hazards (021..025)
    # =========================================================================
    V70RealApiRuleSpec(
        rule_id="VS-V70-021",
        suite_index=21,
        suite_key="suite_21_evm_staking_precompile_wei_rao_drift",
        domain="REAL_API_SUBTENSOR_EVM_MATH",
        name="SubtensorEvmStakingPrecompileWeiRaoRoundingDrift",
        severity="CRITICAL",
        security_severity="9.7",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "evm-precompile", "0x0805"),
        short_desc="Real Subtensor EVM StakingPrecompileV2 (0x0805) call omits exact wei % 10**9 == 0 divisibility check, EIP-155 chain_id (964/945), or limit_price cap.",
        full_desc="Detects real Subtensor Frontier EVM calls targeting StakingPrecompileV2 (0x0000000000000000000000000000000000000805) that convert 18-decimal EVM wei to 9-decimal Substrate rao without enforcing exact amount_wei % 1_000_000_000 == 0 divisibility, EIP-155 chain_id (964 Finney / 945 Testnet), or slippage limits.",
        bittensor_surfaces=("StakingPrecompileV2 (0x0805)", "addStakeLimit", "removeStakeLimit"),
        cross_vm_boundary=True,
        call_names=("call_staking_precompile_v2", "invoke_staking_precompile"),
        compose_call_functions=(),
        required_context_tokens=("0x0000000000000000000000000000000000000805", "0x0805", "STAKING_PRECOMPILE", "amount_wei", "chain_id"),
        expr_hazard_kind="",
        domain_pin_markers=("0x0000000000000000000000000000000000000805", "chain_id", "964", "945"),
        invariant_markers=("amount_wei % 1_000_000_000 == 0", "WEI_PER_RAO", "limit_price", "enforce_wei_rao_exact", "enforce_wei_divisibility=True"),
        integer_rao_markers=("1_000_000_000", "WEI_PER_RAO", "//", "amount_wei"),
        authority_lock_markers=("verify_evm_staking_precompile_guard", "enforce_evm_staking_guard", "chain_id in (964, 945)", "chain_id=964"),
        forbidden_kwarg_values=(("enforce_wei_divisibility", False), ("chain_id", 0)),
        fix_search_token="chain_id=0, enforce_wei_divisibility=False",
        fix_replacement_code="chain_id=964, enforce_wei_divisibility=True",
        fix_description="Pin Subtensor EVM chain_id=964 and enforce exact amount_wei % 10**9 == 0 divisibility.",
        finney_reason="DEEP_DTAO_POOL_EVM_0X0805_WEI_TO_RAO_DRIFT_SURFACE",
        sarif_line_base=22100,
        exposure_divisor=120,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-022",
        suite_index=22,
        suite_key="suite_22_evm_associate_key_chain_id_sig",
        domain="REAL_API_SUBTENSOR_EVM_MATH",
        name="SubtensorEvmAssociateKeyMissingSignatureAndChainId",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-345",
        tags=("security", "external/cwe/cwe-345", "bittensor", "real-api", "associate-evm-key", "eip-155"),
        short_desc="Real Subtensor associate_evm_key call omits EIP-155 chain_id domain separation, block_number freshness window, or ECDSA signature verification.",
        full_desc="Detects real SubtensorModule::associate_evm_key extrinsics binding an H160 EVM address to an SS58 hotkey without verifying ECDSA signature recovery, EIP-155 chain_id (964/945), bounded block_number freshness, or wait_for_finalization=True.",
        bittensor_surfaces=("SubtensorModule::associate_evm_key", "H160", "EIP-155"),
        cross_vm_boundary=True,
        call_names=("associate_evm_key",),
        compose_call_functions=("associate_evm_key",),
        required_context_tokens=("evm_key", "signature", "block_number", "netuid", "SubtensorModule", "chain_id"),
        expr_hazard_kind="",
        domain_pin_markers=("SubtensorModule", "chain_id", "evm_key", "netuid"),
        invariant_markers=("block_number", "MAX_ASSOC_BLOCK_DRIFT", "verify_ecdsa_recovery", "chain_id in (964, 945)", "verify_ecdsa=True"),
        integer_rao_markers=("964", "945", "MAX_ASSOC_BLOCK_DRIFT", "block_number"),
        authority_lock_markers=("wait_for_finalization=True", "verify_evm_assoc_guard", "enforce_evm_assoc_guard"),
        forbidden_kwarg_values=(("verify_ecdsa", False), ("chain_id", 0), ("wait_for_finalization", False)),
        fix_search_token="chain_id=0, verify_ecdsa=False, wait_for_finalization=False",
        fix_replacement_code="chain_id=964, verify_ecdsa=True, wait_for_finalization=True",
        fix_description="Pin chain_id=964, enforce ECDSA recovery verification, and require wait_for_finalization=True.",
        finney_reason="CONCENTRATED_VALIDATOR_CROSS_VM_ASSOCIATE_EVM_KEY_RISK",
        sarif_line_base=22200,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-023",
        suite_index=23,
        suite_key="suite_23_evm_metagraph_subnet_precompile_staticcall",
        domain="REAL_API_SUBTENSOR_EVM_MATH",
        name="SubtensorEvmMetagraphAndSubnetPrecompileUncheckedStaticcall",
        severity="HIGH",
        security_severity="8.8",
        cwe="CWE-252",
        tags=("security", "external/cwe/cwe-252", "bittensor", "real-api", "0x0802", "0x0803", "0x0804"),
        short_desc="Real Subtensor EVM MetagraphPrecompile (0x0802) / SubnetPrecompile (0x0803) / NeuronPrecompile (0x0804) call omits gas cap or return-data validation.",
        full_desc="Detects real Subtensor Frontier EVM calls to MetagraphPrecompile (0x0802), SubnetPrecompile (0x0803), or NeuronPrecompile (0x0804) omitting bounded gas limits, EIP-155 chain_id checks, or non-empty ABI return-length validation.",
        bittensor_surfaces=("MetagraphPrecompile (0x0802)", "SubnetPrecompile (0x0803)", "NeuronPrecompile (0x0804)"),
        cross_vm_boundary=True,
        call_names=("query_metagraph_precompile", "query_subnet_precompile", "query_neuron_precompile"),
        compose_call_functions=(),
        required_context_tokens=("0x0000000000000000000000000000000000000802", "0x0802", "0x0803", "0x0804", "precompile", "gas"),
        expr_hazard_kind="",
        domain_pin_markers=("0x0000000000000000000000000000000000000802", "0x0803", "0x0804", "chain_id"),
        invariant_markers=("gas_limit <=", "MAX_PRECOMPILE_GAS", "len(ret_bytes) >=", "check_return_data=True"),
        integer_rao_markers=("MAX_PRECOMPILE_GAS", "gas_limit", "32"),
        authority_lock_markers=("verify_evm_read_precompile_guard", "enforce_precompile_gas_guard", "chain_id in (964, 945)", "check_return_data=True"),
        forbidden_kwarg_values=(("check_return_data", False), ("gas_limit", 0)),
        fix_search_token="gas_limit=0, check_return_data=False",
        fix_replacement_code="gas_limit=250000, check_return_data=True",
        fix_description="Cap precompile gas_limit (<= 250,000) and validate non-empty ABI return data.",
        finney_reason="SPOT_PRICE_VELOCITY_EVM_PRECOMPILE_STATICCALL_ARB",
        sarif_line_base=22300,
        exposure_divisor=130,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-024",
        suite_index=24,
        suite_key="suite_24_evm_crypto_precompile_malleability",
        domain="REAL_API_SUBTENSOR_EVM_MATH",
        name="SubtensorEvmCryptoPrecompileSignatureMalleability",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-347",
        tags=("security", "external/cwe/cwe-347", "bittensor", "real-api", "0x0402", "0x0403", "evm-withdraw"),
        short_desc="Real Subtensor EVM Ed25519Verify (0x0402) / Sr25519Verify (0x0403) or evm::withdraw omits canonical scalar check, replay nonce, or non-zero recipient guard.",
        full_desc="Detects real Subtensor Frontier EVM Ed25519Verify (0x0402), Sr25519Verify (0x0403), and pallet_evm::withdraw flows lacking canonical low-s scalar checks, single-use replay nonces, or non-zero H160 recipient validation.",
        bittensor_surfaces=("Ed25519Verify (0x0402)", "Sr25519Verify (0x0403)", "pallet_evm::withdraw"),
        cross_vm_boundary=True,
        call_names=("verify_ed25519_precompile", "execute_evm_withdraw"),
        compose_call_functions=("withdraw",),
        required_context_tokens=("0x0000000000000000000000000000000000000402", "0x0402", "0x0403", "evm", "withdraw", "signature"),
        expr_hazard_kind="",
        domain_pin_markers=("0x0000000000000000000000000000000000000402", "0x0403", "EVM", "chain_id"),
        invariant_markers=("canonical_scalar=True", "seen_sig_nonces", "recipient != ZERO_ADDRESS", "enforce_low_s"),
        integer_rao_markers=("1_000_000_000", "WEI_PER_RAO", "nonce"),
        authority_lock_markers=("verify_evm_crypto_withdraw_guard", "enforce_evm_withdraw_guard", "wait_for_finalization=True", "check_replay_nonce=True"),
        forbidden_kwarg_values=(("canonical_scalar", False), ("check_replay_nonce", False)),
        fix_search_token="canonical_scalar=False, check_replay_nonce=False",
        fix_replacement_code="canonical_scalar=True, check_replay_nonce=True",
        fix_description="Enforce canonical Ed25519/Sr25519 scalar check, single-use replay nonce, and non-zero recipient.",
        finney_reason="HIGH_TVL_HHI_CROSS_VM_WITHDRAW_SIGNATURE_RISK",
        sarif_line_base=22400,
        exposure_divisor=125,
    ),
    V70RealApiRuleSpec(
        rule_id="VS-V70-025",
        suite_index=25,
        suite_key="suite_25_float_tao_rao_precision_hazard",
        domain="REAL_API_SUBTENSOR_EVM_MATH",
        name="BittensorFloatTaoRaoAccountingAndDtaoDivZeroHazard",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "integer-rao", "dtao-math"),
        short_desc="Real Bittensor staking/dTAO/emission code uses IEEE-754 float arithmetic (float(...) * 1e9 or / on rao) instead of exact integer rao arithmetic.",
        full_desc="Detects real Bittensor staking, dTAO AMM swap, and emission calculation functions that use IEEE-754 floating-point conversions (float * 1e9, rao / 1e9, tao_in / alpha_in) where real Finney reserves exceed the 2^53 exact float64 integer boundary, causing silent rao rounding drift.",
        bittensor_surfaces=("dTAO constant-product k=tao*alpha", "RAO_PER_TAO=1_000_000_000", "exact integer //"),
        cross_vm_boundary=False,
        call_names=("quote_dtao_swap_rao", "convert_tao_to_rao_amount"),
        compose_call_functions=(),
        required_context_tokens=("rao", "tao", "alpha", "pool", "1e9", "RAO_PER_TAO"),
        expr_hazard_kind="float_rao_math",
        domain_pin_markers=("RAO_PER_TAO", "tao_pool_rao", "alpha_in_rao"),
        invariant_markers=("tao_pool_rao <= 0", "tao_pool_rao > 0", "alpha_in_rao > 0", "use_exact_int_rao=True", "//"),
        integer_rao_markers=("1_000_000_000", "RAO_PER_TAO", "//"),
        authority_lock_markers=("verify_integer_rao_math_guard", "enforce_exact_rao_guard", "use_exact_int_rao=True", "quoted_out_rao=quoted_out"),
        forbidden_kwarg_values=(("use_exact_int_rao", False),),
        fix_search_token="int((float(alpha_in_rao) * (stake_in_rao / 1e9)) / ((tao_pool_rao + stake_in_rao) / 1e9))",
        fix_replacement_code="(alpha_in_rao * stake_in_rao) // (tao_pool_rao + stake_in_rao)",
        fix_description="Replace IEEE-754 float TAO/rao division with exact integer rao arithmetic (RAO_PER_TAO = 1_000_000_000).",
        finney_reason="DTAO_RESERVE_PRODUCT_K_EXCEEDS_FLOAT64_2_53_EXACT_BOUND",
        sarif_line_base=22500,
        exposure_divisor=120,
    ),
)

V70_SPEC_BY_ID: Dict[str, V70RealApiRuleSpec] = {s.rule_id: s for s in V70_REAL_API_RULE_SPECS}
V70_DOMAINS: Tuple[str, ...] = (
    "REAL_API_STAKING_DTAO_SDK",
    "REAL_API_YUMA_WEIGHTS_CRV3",
    "REAL_API_LIFECYCLE_PROXY_GOV",
    "REAL_API_AXON_DENDRITE_EPISTULA",
    "REAL_API_SUBTENSOR_EVM_MATH",
)

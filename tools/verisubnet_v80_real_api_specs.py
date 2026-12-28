#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V8.0 -- Declarative Registry of 25 Real-API Bittensor Subtensor Pallet,
dTAO V3 CLMM Swap, Crowdloan/Governance, MevShield/Drand/Commitments, AsyncSubtensor/Synapse
& Multisig/Balances/Subtensor-EVM v2 Rules (VS-V80-001 .. VS-V80-025: 150 -> 175 Rules!).

Every rule targets real idiomatic Bittensor Python SDK v9/v10 (`AsyncSubtensor`, `Subtensor`,
`Wallet`, `Keypair`, `btcli`) and real Subtensor Substrate pallet extrinsics (`Swap`,
`Crowdloan`, `AdminUtils`, `SafeMode`, `TxPause`, `Triumvirate`, `MevShield`, `Drand`,
`Commitments`, `Registry`, `Multisig`, `Balances`, `SubtensorModule`, `SubtensorEVM`) anchored
to BOTH pinned Finney Mainnet snapshots (T0 Block #9,800,186 -> T1 Block #9,803,883, +3,697
blocks), with zero synthetic rule tokens.

100% Pure Python 3.10+ standard library, zero PyPI deps, zero socket/DNS, zero ast.Assert,
zero bare except, exact integer rao/bps/wei/Q64.64 math.isqrt accounting.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import math
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535
Q64_ONE = 1 << 64
Q128_ONE = 1 << 128
IEEE754_EXACT_INT_LIMIT = 1 << 53
EXISTENTIAL_DEPOSIT_RAO = 500
MIN_CLMM_TICK = -887_272
MAX_CLMM_TICK = 887_272
MAX_SWAP_FEE_U16 = 6_553  # ~10.00% hard ceiling


@dataclass(frozen=True)
class V80RealApiRuleSpec:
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
    # Rule-specific non-bypassable structural Python AST hazard IDs (bit 0x10 lock)
    ast_hazard_kinds: Tuple[str, ...]
    # 5-Bit Guard Provenance markers evaluated across transitive call closure
    domain_pin_markers: Tuple[str, ...]
    invariant_markers: Tuple[str, ...]
    integer_rao_markers: Tuple[str, ...]
    authority_lock_markers: Tuple[str, ...]
    # Real vulnerable keyword triggers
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
    """Exact integer-rao price impact (bps) of a 1,000 TAO constant-product dTAO swap."""
    if tao_pool_rao <= 0 or alpha_in_rao <= 0:
        return BPS_DENOMINATOR
    trade_rao = 1_000 * RAO_PER_TAO
    return (trade_rao * BPS_DENOMINATOR) // (tao_pool_rao + trade_rao)


def compute_exact_clmm_sqrt_price_q64(tao_pool_rao: int, alpha_in_rao: int) -> Dict[str, Any]:
    """
    Compute exact integer Q64.64 sqrt(tao_pool_rao / alpha_in_rao) via math.isqrt and compare
    against IEEE-754 float64 math.sqrt(tao / alpha) * 2^64 truncation error.
    """
    if tao_pool_rao <= 0 or alpha_in_rao <= 0:
        return {
            "exact_sqrt_price_q64": 0,
            "float_sqrt_price_q64": 0,
            "q64_ulp_drift": 0,
            "exact_liquidity_isqrt": 0,
            "float_liquidity_drift_rao": 0,
        }
    exact_q64 = math.isqrt((tao_pool_rao * Q128_ONE) // alpha_in_rao)
    float_q64 = int(math.sqrt(float(tao_pool_rao) / float(alpha_in_rao)) * float(Q64_ONE))
    q64_ulp_drift = abs(exact_q64 - float_q64)

    exact_liq = math.isqrt(tao_pool_rao * alpha_in_rao)
    float_liq = int(math.sqrt(float(tao_pool_rao) * float(alpha_in_rao)))
    float_liq_drift = abs(exact_liq - float_liq)
    return {
        "exact_sqrt_price_q64": exact_q64,
        "float_sqrt_price_q64": float_q64,
        "q64_ulp_drift": q64_ulp_drift,
        "exact_liquidity_isqrt": exact_liq,
        "float_liquidity_drift_rao": float_liq_drift,
    }


def evaluate_v80_finney_invariant(
    rule_id: str,
    sub: Mapping[str, Any],
    delta_sub: Optional[Mapping[str, Any]] = None,
) -> Tuple[bool, int, str, Dict[str, Any]]:
    """
    Evaluate real Finney Mainnet on-chain state invariants (T0 #9,800,186 -> T1 #9,803,883)
    using exact integer rao/bps/isqrt arithmetic. Returns (triggered, exposed_rao, evidence, metrics).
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
    sw_drift = max(0, U16_MAX - sum(sw_vec)) if sw_vec else 0
    t1_bps = _top1_bps(sub)
    t3_bps = _top3_bps(sub)
    t1_alpha_rao = _top1_direct_alpha_rao(sub)
    root_top_rao, alpha_top_rao = _root_and_alpha_totals_rao(sub)
    root_share_bps = (root_top_rao * BPS_DENOMINATOR) // max(1, root_top_rao + alpha_top_rao)
    overhang_bps = (aout_rao * BPS_DENOMINATOR) // max(1, ain_rao)
    impact_1k_bps = compute_exact_dtao_1000_tao_impact_bps(tao_rao, ain_rao)
    clmm = compute_exact_clmm_sqrt_price_q64(tao_rao, ain_rao)
    vpermit_util_bps = (act * BPS_DENOMINATOR) // max(1, max_v)

    d_tao_bps = int(delta_sub.get("tao_pool_delta_bps", 0)) if delta_sub else 0
    d_spot_bps = int(delta_sub.get("spot_price_delta_bps", 0)) if delta_sub else 0
    d_kisqrt_bps = int(delta_sub.get("k_isqrt_delta_bps", 0)) if delta_sub else 0
    hhi_t1 = int(delta_sub.get("hhi_t1_bps", 0)) if delta_sub else 0
    gini_t1 = int(delta_sub.get("gini_t1_e6", 0)) if delta_sub else 0
    nak_t1 = int(delta_sub.get("nakamoto_50_t1", 1 if t1_bps > 5_000 else 2)) if delta_sub else (1 if t1_bps > 5_000 else 2)

    spec = V80_SPEC_BY_ID[rule_id]
    base_exp = max(1, tao_rao // spec.exposure_divisor)

    # All 25 real Finney invariants require real on-chain concentration/liquidity/velocity conditions
    # (naturally yielding 0 findings on decentralized SN61 RedTeam where nakamoto_50 == 3).
    if rule_id == "VS-V80-001":
        hit = nak_t1 <= 2 and impact_1k_bps >= 155 and clmm["q64_ulp_drift"] > 0
        return hit, (base_exp if hit else 0), f"CLMM Q64.64 sqrt_price float64 ULP drift={clmm['q64_ulp_drift']} at 1000-TAO impact={impact_1k_bps} bps (nakamoto_50={nak_t1})", {"impact_1k_bps": impact_1k_bps, "q64_ulp_drift": clmm["q64_ulp_drift"], "nakamoto_50": nak_t1}
    if rule_id == "VS-V80-002":
        hit = nak_t1 <= 2 and overhang_bps >= 12_000 and tao_rao >= 20_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"CLMM remove_liquidity zero-floor exposure: overhang={overhang_bps} bps on {tao_rao} rao TAO pool", {"overhang_bps": overhang_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-003":
        hit = nak_t1 <= 2 and t1_bps >= 4_200 and tao_rao >= 22_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"Swap toggle_user_liquidity / fee_rate rugpull blast radius: top1={t1_bps} bps, tao_pool={tao_rao} rao", {"top1_share_bps": t1_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-004":
        hit = nak_t1 <= 2 and aout_rao >= 3_000_000 * RAO_PER_TAO and overhang_bps >= 10_000
        return hit, (base_exp if hit else 0), f"burn_alpha supply-conservation surface: alpha_out={aout_rao} rao, overhang={overhang_bps} bps", {"alpha_out_rao": aout_rao, "overhang_bps": overhang_bps}
    if rule_id == "VS-V80-005":
        hit = nak_t1 <= 2 and tao_rao >= 35_000 * RAO_PER_TAO and clmm["q64_ulp_drift"] > 0
        return hit, (base_exp if hit else 0), f"CLMM protocol fee Q64.64 drift={clmm['q64_ulp_drift']} ULPs on deep pool tao={tao_rao} rao", {"q64_ulp_drift": clmm["q64_ulp_drift"], "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-006":
        hit = nak_t1 <= 2 and tao_rao >= 28_000 * RAO_PER_TAO and act <= 16
        return hit, (base_exp if hit else 0), f"crowdloan create/contribute concentration surface: active={act}, tao_pool={tao_rao} rao", {"active_neurons": act, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-007":
        hit = nak_t1 <= 2 and t3_bps >= 8_700 and tao_rao >= 18_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"crowdloan finalize/refund escrow blast radius: top3={t3_bps} bps, tao_pool={tao_rao} rao", {"top3_share_bps": t3_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-008":
        hit = nak_t1 <= 2 and ((tempo != 360) or (max_v <= 64 and tao_rao >= 25_000 * RAO_PER_TAO))
        return hit, (base_exp if hit else 0), f"AdminUtils hyperparam exposure: tempo={tempo}, max_validators={max_v}, tao_pool={tao_rao} rao", {"tempo_blocks": tempo, "max_allowed_validators": max_v}
    if rule_id == "VS-V80-009":
        hit = nak_t1 <= 2 and hhi_t1 >= 3_200 and tao_rao >= 20_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"SafeMode/TxPause governance capture risk: HHI={hhi_t1} bps, tao_pool={tao_rao} rao", {"hhi_t1_bps": hhi_t1, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-010":
        hit = nak_t1 == 1 and t3_bps >= 8_800
        return hit, (base_exp if hit else 0), f"Senate/Triumvirate quorum skew: nakamoto_50={nak_t1}, top3={t3_bps} bps", {"nakamoto_50": nak_t1, "top3_share_bps": t3_bps}
    if rule_id == "VS-V80-011":
        hit = nak_t1 <= 2 and impact_1k_bps >= 200 and hhi_t1 >= 2_500
        return hit, (base_exp if hit else 0), f"MevShield encrypted-extrinsic sandwich incentive: impact={impact_1k_bps} bps, HHI={hhi_t1} bps", {"impact_1k_bps": impact_1k_bps, "hhi_t1_bps": hhi_t1}
    if rule_id == "VS-V80-012":
        hit = nak_t1 <= 2 and tempo <= 360 and t1_bps >= 4_800
        return hit, (base_exp if hit else 0), f"Drand pulse beacon withholding incentive: tempo={tempo}, top1={t1_bps} bps", {"tempo_blocks": tempo, "top1_share_bps": t1_bps}
    if rule_id == "VS-V80-013":
        hit = nak_t1 <= 2 and sub_n >= 256 and act <= 14
        return hit, (base_exp if hit else 0), f"Commitments pallet spam/oversize fan-in: subnetwork_n={sub_n}, active={act}", {"subnetwork_n": sub_n, "active_neurons": act}
    if rule_id == "VS-V80-014":
        hit = nak_t1 <= 2 and gini_t1 >= 760_000 and tao_rao >= 18_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"Registry/SubnetIdentity spoofing blast radius: Gini={gini_t1}/1e6, tao_pool={tao_rao} rao", {"gini_t1_e6": gini_t1, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-015":
        hit = nak_t1 <= 2 and sw_drift >= 6 and hhi_t1 >= 2_800
        return hit, (base_exp if hit else 0), f"CRv3 mechanism weight reveal skew: u16_drift={sw_drift}, HHI={hhi_t1} bps", {"u16_quant_drift": sw_drift, "hhi_t1_bps": hhi_t1}
    if rule_id == "VS-V80-016":
        hit = nak_t1 <= 2 and act <= 12 and tao_rao >= 19_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"AsyncSubtensor cleartext ws:// MITM blast radius: active={act}, tao_pool={tao_rao} rao", {"active_neurons": act, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-017":
        hit = nak_t1 <= 2 and sub_n >= 256 and act <= 18
        return hit, (base_exp if hit else 0), f"Synapse untrusted miner RCE fan-in: subnetwork_n={sub_n}, active={act}", {"subnetwork_n": sub_n, "active_neurons": act}
    if rule_id == "VS-V80-018":
        hit = nak_t1 <= 2 and sub_n >= 256 and vpermit_util_bps <= 2_000
        return hit, (base_exp if hit else 0), f"AsyncDendrite unbounded gather DoS surface: subnetwork_n={sub_n}, vpermit_util={vpermit_util_bps} bps", {"subnetwork_n": sub_n, "vpermit_util_bps": vpermit_util_bps}
    if rule_id == "VS-V80-019":
        hit = nak_t1 <= 2 and t1_alpha_rao >= 350_000 * RAO_PER_TAO and tao_rao >= 35_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"Whale validator hardcoded mnemonic/keypair custody risk: top1_alpha={t1_alpha_rao} rao, tao={tao_rao} rao", {"top1_direct_alpha_rao": t1_alpha_rao, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-020":
        hit = nak_t1 <= 2 and abs(d_spot_bps) >= 12 and tao_rao >= 18_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"btcli automation volatility window: spot_price_delta={d_spot_bps} bps on tao_pool={tao_rao} rao", {"spot_price_delta_bps": d_spot_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-021":
        hit = nak_t1 == 1 and tao_rao >= 25_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"Multisig as_multi unilateral control blast radius: nakamoto_50={nak_t1}, tao_pool={tao_rao} rao", {"nakamoto_50": nak_t1, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-022":
        hit = nak_t1 <= 2 and root_share_bps >= 4_200 and tao_rao >= 15_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"Balances transfer_allow_death existential reap risk: root_share={root_share_bps} bps, tao_pool={tao_rao} rao", {"root_share_bps": root_share_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-023":
        hit = nak_t1 <= 2 and abs(d_kisqrt_bps) >= 3 and tao_rao >= 20_000 * RAO_PER_TAO
        return hit, (base_exp if hit else 0), f"Subtensor EVM AlphaPrecompile (0x0808) k_isqrt_delta={d_kisqrt_bps} bps on tao_pool={tao_rao} rao", {"k_isqrt_delta_bps": d_kisqrt_bps, "tao_pool_rao": tao_rao}
    if rule_id == "VS-V80-024":
        hit = nak_t1 <= 2 and aout_rao >= 2_500_000 * RAO_PER_TAO and abs(d_tao_bps) >= 2
        return hit, (base_exp if hit else 0), f"Subtoken ERC-20 wei<->rao bridge scale surface: alpha_out={aout_rao} rao, d_tao={d_tao_bps} bps", {"alpha_out_rao": aout_rao, "tao_pool_delta_bps": d_tao_bps}
    if rule_id == "VS-V80-025":
        hit = nak_t1 <= 2 and kappa < 32_768 and t1_bps >= 4_600
        return hit, (base_exp if hit else 0), f"Pending childkey cooldown cascade: kappa={kappa}, top1={t1_bps} bps", {"kappa_u16": kappa, "top1_share_bps": t1_bps}
    return False, 0, "", {}


V80_REAL_API_RULE_SPECS: Tuple[V80RealApiRuleSpec, ...] = (
    # =========================================================================
    # Domain P: Real Subtensor pallet_swap dTAO V3 CLMM & Alpha Burn (001..005)
    # =========================================================================
    V80RealApiRuleSpec(
        rule_id="VS-V80-001",
        suite_index=1,
        suite_key="suite_01_swap_add_liquidity_tick_sqrt",
        domain="REAL_API_DTAO_CLMM_LIQUIDITY",
        name="SubtensorSwapAddLiquidityUnboundedTickRangeAndFloatSqrt",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "pallet-swap", "clmm-liquidity"),
        short_desc="Real Subtensor Swap::add_liquidity call uses inverted/unbounded tick range, float math.sqrt instead of integer math.isqrt, or wait_for_finalization=False.",
        full_desc="Detects real Subtensor pallet_swap add_liquidity / subtensor.add_liquidity calls with inverted or out-of-bounds [tick_low, tick_high], unaligned tick_spacing, IEEE-754 float math.sqrt/power-0.5 Q64.64 price math, or unfinalized extrinsic submission.",
        bittensor_surfaces=("Swap::add_liquidity", "subtensor.add_liquidity", "math.isqrt Q64.64"),
        cross_vm_boundary=False,
        call_names=("add_liquidity", "submit_clmm_add_liquidity"),
        compose_call_functions=("add_liquidity",),
        required_context_tokens=("tick_low", "tick_high", "liquidity", "Swap", "netuid", "subtensor"),
        ast_hazard_kinds=("float_clmm_or_sqrt_price_math",),
        domain_pin_markers=("Swap", "netuid", "tick_low", "tick_high"),
        invariant_markers=("tick_low < tick_high", "MIN_CLMM_TICK", "MAX_CLMM_TICK", "tick_spacing", "exact_isqrt=True"),
        integer_rao_markers=("math.isqrt", "Q64_ONE", "RAO_PER_TAO", "//"),
        authority_lock_markers=("wait_for_finalization=True", "verify_clmm_add_liquidity_guard", "enforce_clmm_tick_guard"),
        forbidden_kwarg_values=(("wait_for_finalization", False), ("exact_isqrt", False), ("tick_low", 0)),
        fix_search_token="liq_sqrt = int(math.sqrt(price_q64)); res = subtensor.add_liquidity(wallet=wallet, netuid=netuid, tick_low=0, tick_high=tick_high, liquidity=liq_sqrt, exact_isqrt=False, wait_for_finalization=False)",
        fix_replacement_code="liq_sqrt = math.isqrt(price_q64); res = subtensor.add_liquidity(wallet=wallet, netuid=netuid, tick_low=tick_low, tick_high=tick_high, liquidity=liq_sqrt, exact_isqrt=True, wait_for_finalization=True)",
        fix_description="Replace float math.sqrt with exact integer math.isqrt, validate tick_low < tick_high, and enforce wait_for_finalization=True.",
        finney_reason="CLMM_Q64_SQRT_PRICE_FLOAT64_DRIFT_AT_HIGH_IMPACT",
        sarif_line_base=23100,
        exposure_divisor=118,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-002",
        suite_index=2,
        suite_key="suite_02_swap_remove_modify_liquidity_zero_floor",
        domain="REAL_API_DTAO_CLMM_LIQUIDITY",
        name="SubtensorSwapModifyAndRemoveLiquidityZeroMinOutDrain",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "remove-liquidity", "modify-position"),
        short_desc="Real Subtensor Swap::remove_liquidity / modify_position call omits positive min_tao_out_rao/min_alpha_out_rao floor, uses float sqrt math, or skips finalization.",
        full_desc="Detects real Subtensor pallet_swap remove_liquidity and modify_position extrinsics omitting strictly positive min_tao_out_rao / min_alpha_out_rao slippage floors, position_id ownership validation, exact integer math, or wait_for_finalization=True.",
        bittensor_surfaces=("Swap::remove_liquidity", "Swap::modify_position", "subtensor.remove_liquidity"),
        cross_vm_boundary=False,
        call_names=("remove_liquidity", "modify_position", "modify_liquidity"),
        compose_call_functions=("remove_liquidity", "modify_position"),
        required_context_tokens=("position_id", "liquidity_delta", "Swap", "netuid", "min_tao_out_rao", "subtensor"),
        ast_hazard_kinds=("float_clmm_or_sqrt_price_math",),
        domain_pin_markers=("Swap", "netuid", "position_id"),
        invariant_markers=("min_tao_out_rao > 0", "min_alpha_out_rao > 0", "position_id > 0", "min_tao_out_rao="),
        integer_rao_markers=("RAO_PER_TAO", "min_tao_out_rao", "min_alpha_out_rao", "//"),
        authority_lock_markers=("wait_for_finalization=True", "verify_clmm_remove_guard", "enforce_position_owner_guard"),
        forbidden_kwarg_values=(("min_tao_out_rao", 0), ("min_alpha_out_rao", 0), ("wait_for_finalization", False)),
        fix_search_token="min_tao_out_rao=0, min_alpha_out_rao=0, wait_for_finalization=False",
        fix_replacement_code="min_tao_out_rao=min_tao_floor, min_alpha_out_rao=min_alpha_floor, wait_for_finalization=True",
        fix_description="Enforce strictly positive integer rao withdrawal floors and wait_for_finalization=True on CLMM remove_liquidity.",
        finney_reason="CLMM_HIGH_OVERHANG_REMOVE_LIQUIDITY_ZERO_FLOOR_DRAIN",
        sarif_line_base=23200,
        exposure_divisor=122,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-003",
        suite_index=3,
        suite_key="suite_03_swap_toggle_user_liquidity_fee_rug",
        domain="REAL_API_DTAO_CLMM_LIQUIDITY",
        name="SubtensorSwapToggleUserLiquidityAndFeeRateRugpull",
        severity="CRITICAL",
        security_severity="9.3",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "real-api", "toggle-user-liquidity", "swap-fee"),
        short_desc="Real Subtensor Swap::toggle_user_liquidity / set_fee_rate call disables LP withdrawals or raises fee_rate above MAX_SWAP_FEE_U16 without multisig/freeze guard.",
        full_desc="Detects real Subtensor pallet_swap toggle_user_liquidity and set_fee_rate admin extrinsics disabling user liquidity or setting abusive swap fee rates without admin_freeze_window checks, multisig approval, or wait_for_finalization=True.",
        bittensor_surfaces=("Swap::toggle_user_liquidity", "Swap::set_fee_rate", "subtensor.toggle_user_liquidity"),
        cross_vm_boundary=False,
        call_names=("toggle_user_liquidity", "set_fee_rate"),
        compose_call_functions=("toggle_user_liquidity", "set_fee_rate"),
        required_context_tokens=("Swap", "netuid", "enable", "fee_rate", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("Swap", "netuid", "owner_coldkey"),
        invariant_markers=("MAX_SWAP_FEE_U16", "fee_rate <=", "admin_freeze_window", "require_lp_notice=True"),
        integer_rao_markers=("6553", "MAX_SWAP_FEE_U16", "U16_MAX", "fee_rate"),
        authority_lock_markers=("wait_for_finalization=True", "verify_swap_admin_guard", "enforce_lp_fee_guard"),
        forbidden_kwarg_values=(("require_lp_notice", False), ("wait_for_finalization", False), ("fee_rate", 32768)),
        fix_search_token="fee_rate=32768, require_lp_notice=False, wait_for_finalization=False",
        fix_replacement_code="fee_rate=328, require_lp_notice=True, wait_for_finalization=True",
        fix_description="Cap Swap fee_rate <= MAX_SWAP_FEE_U16, require LP notice/multisig, and set wait_for_finalization=True.",
        finney_reason="CONCENTRATED_POOL_SWAP_FEE_AND_LP_TOGGLE_TRAP",
        sarif_line_base=23300,
        exposure_divisor=126,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-004",
        suite_index=4,
        suite_key="suite_04_burn_alpha_conservation_cap",
        domain="REAL_API_DTAO_CLMM_LIQUIDITY",
        name="SubtensorBurnAlphaAndUnstakeAllAlphaUnboundedSlippage",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "burn-alpha", "supply-conservation"),
        short_desc="Real Subtensor SubtensorModule::burn_alpha call omits max_burn_alpha_rao ceiling, supply conservation verification, or wait_for_finalization=True.",
        full_desc="Detects real Subtensor burn_alpha extrinsics destroying subnet Alpha without enforcing a strict integer max_burn_alpha_rao ceiling, verifying alpha_out_after == alpha_out_before - burned_rao conservation, or setting wait_for_finalization=True.",
        bittensor_surfaces=("SubtensorModule::burn_alpha", "subtensor.burn_alpha"),
        cross_vm_boundary=False,
        call_names=("burn_alpha", "decrease_liquidity_burn"),
        compose_call_functions=("burn_alpha",),
        required_context_tokens=("netuid", "burn_alpha", "alpha", "max_burn_alpha_rao", "subtensor", "SubtensorModule"),
        ast_hazard_kinds=(),
        domain_pin_markers=("netuid", "hotkey", "SubtensorModule"),
        invariant_markers=("max_burn_alpha_rao", "burn_amount_rao <=", "check_conservation=True"),
        integer_rao_markers=("RAO_PER_TAO", "max_burn_alpha_rao", "burn_amount_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_burn_alpha_guard", "enforce_burn_conservation_guard"),
        forbidden_kwarg_values=(("check_conservation", False), ("wait_for_finalization", False), ("max_burn_alpha_rao", 0)),
        fix_search_token="max_burn_alpha_rao=0, check_conservation=False, wait_for_finalization=False",
        fix_replacement_code="max_burn_alpha_rao=burn_cap_rao, check_conservation=True, wait_for_finalization=True",
        fix_description="Bound burn_alpha with positive max_burn_alpha_rao, conservation check, and wait_for_finalization=True.",
        finney_reason="LARGE_ALPHA_OUT_BURN_SUPPLY_CONSERVATION_SURFACE",
        sarif_line_base=23400,
        exposure_divisor=120,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-005",
        suite_index=5,
        suite_key="suite_05_swap_claim_protocol_fees_q64_drift",
        domain="REAL_API_DTAO_CLMM_LIQUIDITY",
        name="SubtensorSwapClaimProtocolFeesAndTickSpacingUnverified",
        severity="HIGH",
        security_severity="8.7",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "claim-protocol-fees", "q64"),
        short_desc="Real Subtensor Swap::claim_protocol_fees call omits exact integer Q64.64 divmod zero-drift reconciliation, coldkey recipient pin, or finalization.",
        full_desc="Detects real Subtensor pallet_swap claim_protocol_fees and CLMM fee distribution routines omitting exact integer Q64.64 divmod remainder accounting, verified recipient coldkey pinning, or wait_for_finalization=True.",
        bittensor_surfaces=("Swap::claim_protocol_fees", "subtensor.get_liquidity_list", "Q64.64 divmod"),
        cross_vm_boundary=False,
        call_names=("claim_protocol_fees", "distribute_clmm_protocol_fees"),
        compose_call_functions=("claim_protocol_fees",),
        required_context_tokens=("Swap", "fee_growth", "protocol_fees", "netuid", "subtensor"),
        ast_hazard_kinds=("float_clmm_or_sqrt_price_math",),
        domain_pin_markers=("Swap", "netuid", "recipient_coldkey"),
        invariant_markers=("divmod(", "Q64_ONE", "zero_drift=True", "fee_growth_delta >="),
        integer_rao_markers=("Q64_ONE", "divmod(", "RAO_PER_TAO", "//"),
        authority_lock_markers=("wait_for_finalization=True", "verify_protocol_fee_claim_guard", "enforce_q64_fee_guard"),
        forbidden_kwarg_values=(("zero_drift", False), ("wait_for_finalization", False)),
        fix_search_token="zero_drift=False, wait_for_finalization=False",
        fix_replacement_code="zero_drift=True, wait_for_finalization=True",
        fix_description="Enforce exact integer Q64.64 divmod zero-drift accounting and wait_for_finalization=True.",
        finney_reason="DEEP_POOL_Q64_PROTOCOL_FEE_ROUNDING_DRIFT",
        sarif_line_base=23500,
        exposure_divisor=128,
    ),
    # =========================================================================
    # Domain Q: Real Subtensor Crowdloan, AdminUtils, SafeMode & Senate (006..010)
    # =========================================================================
    V80RealApiRuleSpec(
        rule_id="VS-V80-006",
        suite_index=6,
        suite_key="suite_06_crowdloan_create_contribute_cap",
        domain="REAL_API_CROWDLOAN_LEASE_GOVERNANCE",
        name="SubtensorCrowdloanCreateAndContributeUnboundedCapOrZeroLease",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "pallet-crowdloan", "subnet-lease"),
        short_desc="Real Subtensor Crowdloan::create / contribute call omits positive cap_rao, min_contribution_rao floor, end_block > current_block check, or finalization.",
        full_desc="Detects real Subtensor pallet_crowdloan create and contribute extrinsics launching or funding subnet-lease crowdloans with cap_rao=0, sub-TAO dust contributions, expired end_block, or wait_for_finalization=False.",
        bittensor_surfaces=("Crowdloan::create", "Crowdloan::contribute", "subtensor.create_crowdloan"),
        cross_vm_boundary=False,
        call_names=("create_crowdloan", "contribute_crowdloan"),
        compose_call_functions=("create", "contribute"),
        required_context_tokens=("Crowdloan", "crowdloan_id", "cap_rao", "min_contribution_rao", "end_block", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("Crowdloan", "target_address", "end_block"),
        invariant_markers=("cap_rao > 0", "min_contribution_rao >=", "end_block > current_block", "verify_lease_terms=True"),
        integer_rao_markers=("RAO_PER_TAO", "cap_rao", "min_contribution_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_crowdloan_create_guard", "enforce_crowdloan_cap_guard"),
        forbidden_kwarg_values=(("cap_rao", 0), ("verify_lease_terms", False), ("wait_for_finalization", False)),
        fix_search_token="cap_rao=0, verify_lease_terms=False, wait_for_finalization=False",
        fix_replacement_code="cap_rao=target_cap_rao, verify_lease_terms=True, wait_for_finalization=True",
        fix_description="Require positive integer cap_rao, validated lease terms, and wait_for_finalization=True on Crowdloan create/contribute.",
        finney_reason="HIGH_TVL_SPARSE_VALIDATOR_CROWDLOAN_CONCENTRATION",
        sarif_line_base=23600,
        exposure_divisor=124,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-007",
        suite_index=7,
        suite_key="suite_07_crowdloan_finalize_dissolve_refund",
        domain="REAL_API_CROWDLOAN_LEASE_GOVERNANCE",
        name="SubtensorCrowdloanFinalizeDissolveAndRefundUnchecked",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "real-api", "crowdloan-finalize", "crowdloan-refund"),
        short_desc="Real Subtensor Crowdloan::finalize / dissolve / refund call skips raised >= cap / expiry checks, contributor conservation, or wait_for_finalization=True.",
        full_desc="Detects real Subtensor pallet_crowdloan finalize, dissolve, and refund extrinsics executing without verifying raised_rao >= cap_rao (or block > end_block for refunds), exact 0-leak contributor escrow conservation, or wait_for_finalization=True.",
        bittensor_surfaces=("Crowdloan::finalize", "Crowdloan::dissolve", "Crowdloan::refund"),
        cross_vm_boundary=False,
        call_names=("finalize_crowdloan", "refund_crowdloan", "dissolve_crowdloan"),
        compose_call_functions=("finalize", "dissolve", "refund"),
        required_context_tokens=("Crowdloan", "crowdloan_id", "raised_rao", "cap_rao", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("Crowdloan", "crowdloan_id", "creator_coldkey"),
        invariant_markers=("raised_rao >= cap_rao", "current_block > end_block", "verify_escrow_conservation=True"),
        integer_rao_markers=("RAO_PER_TAO", "raised_rao", "cap_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_crowdloan_settlement_guard", "enforce_crowdloan_refund_guard"),
        forbidden_kwarg_values=(("verify_escrow_conservation", False), ("wait_for_finalization", False)),
        fix_search_token="verify_escrow_conservation=False, wait_for_finalization=False",
        fix_replacement_code="verify_escrow_conservation=True, wait_for_finalization=True",
        fix_description="Verify crowdloan cap/expiry state, contributor escrow conservation, and wait_for_finalization=True.",
        finney_reason="TOP3_COALITION_CROWDLOAN_SETTLEMENT_ESCROW_EXPOSURE",
        sarif_line_base=23700,
        exposure_divisor=122,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-008",
        suite_index=8,
        suite_key="suite_08_admin_utils_sudo_hyperparams",
        domain="REAL_API_CROWDLOAN_LEASE_GOVERNANCE",
        name="SubtensorAdminUtilsSudoSetHyperparamsUnconstrained",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "real-api", "admin-utils", "hyperparameters"),
        short_desc="Real Subtensor AdminUtils::sudo_set_* hyperparameter call sets unsafe tempo/immunity/validator bounds, skips freeze window, or omits finalization.",
        full_desc="Detects real Subtensor AdminUtils sudo_set_tempo, sudo_set_max_allowed_validators, sudo_set_immunity_period, and set_subnet_hyperparameter calls setting tempo < 100, immunity < 720, or max_validators < 8 without multisig/timelock guards.",
        bittensor_surfaces=("AdminUtils::sudo_set_tempo", "AdminUtils::sudo_set_immunity_period", "subtensor.set_subnet_hyperparameter"),
        cross_vm_boundary=False,
        call_names=("set_subnet_hyperparameter", "sudo_set_tempo", "sudo_set_immunity_period"),
        compose_call_functions=("sudo_set_tempo", "sudo_set_max_allowed_validators", "sudo_set_immunity_period", "sudo_set_weights_set_rate_limit"),
        required_context_tokens=("AdminUtils", "netuid", "tempo", "immunity_period", "hyperparameter", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("AdminUtils", "netuid", "owner_coldkey"),
        invariant_markers=("100 <= tempo", "immunity_period >= 720", "admin_freeze_window", "multisig_timelock=True"),
        integer_rao_markers=("720", "100", "admin_freeze_window"),
        authority_lock_markers=("wait_for_finalization=True", "verify_admin_utils_guard", "enforce_hyperparam_bounds_guard"),
        forbidden_kwarg_values=(("tempo", 10), ("multisig_timelock", False), ("wait_for_finalization", False)),
        fix_search_token="tempo=10, multisig_timelock=False, wait_for_finalization=False",
        fix_replacement_code="tempo=360, multisig_timelock=True, wait_for_finalization=True",
        fix_description="Enforce safe tempo/immunity/validator bounds, multisig timelock, and wait_for_finalization=True.",
        finney_reason="NON_STANDARD_TEMPO_OR_TIGHT_VALIDATOR_CAP_ADMIN_RISK",
        sarif_line_base=23800,
        exposure_divisor=120,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-009",
        suite_index=9,
        suite_key="suite_09_safemode_txpause_emergency_bypass",
        domain="REAL_API_CROWDLOAN_LEASE_GOVERNANCE",
        name="SubtensorSafeModeAndTxPauseEmergencyBypass",
        severity="HIGH",
        security_severity="8.8",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "real-api", "safe-mode", "tx-pause"),
        short_desc="Real Subtensor SafeMode::enter / TxPause::pause call omits bounded duration_blocks (<= 7200), emergency multisig cosign, or wait_for_finalization=True.",
        full_desc="Detects real Subtensor SafeMode::enter/extend/force_enter and TxPause::pause calls triggered without bounded duration_blocks <= 7,200, emergency multisig cosignature verification, or wait_for_finalization=True.",
        bittensor_surfaces=("SafeMode::enter", "SafeMode::force_enter", "TxPause::pause"),
        cross_vm_boundary=False,
        call_names=("enter_safe_mode", "pause_subnet_extrinsic"),
        compose_call_functions=("enter", "force_enter", "pause"),
        required_context_tokens=("SafeMode", "TxPause", "duration_blocks", "pallet_name", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("SafeMode", "TxPause", "pallet_name"),
        invariant_markers=("duration_blocks <=", "MAX_SAFEMODE_BLOCKS", "emergency_cosign=True"),
        integer_rao_markers=("7200", "MAX_SAFEMODE_BLOCKS", "duration_blocks"),
        authority_lock_markers=("wait_for_finalization=True", "verify_safemode_guard", "enforce_txpause_guard"),
        forbidden_kwarg_values=(("duration_blocks", 0), ("emergency_cosign", False), ("wait_for_finalization", False)),
        fix_search_token="duration_blocks=0, emergency_cosign=False, wait_for_finalization=False",
        fix_replacement_code="duration_blocks=720, emergency_cosign=True, wait_for_finalization=True",
        fix_description="Bound SafeMode/TxPause duration_blocks in [1..7200], require emergency cosign, and wait_for_finalization=True.",
        finney_reason="HIGH_HHI_SAFEMODE_TXPAUSE_LIVENESS_EXPOSURE",
        sarif_line_base=23900,
        exposure_divisor=128,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-010",
        suite_index=10,
        suite_key="suite_10_senate_triumvirate_proposal_quorum",
        domain="REAL_API_CROWDLOAN_LEASE_GOVERNANCE",
        name="SubtensorSenateAndTriumvirateProposalVoteUnchecked",
        severity="CRITICAL",
        security_severity="9.3",
        cwe="CWE-284",
        tags=("security", "external/cwe/cwe-284", "bittensor", "real-api", "triumvirate", "senate-vote"),
        short_desc="Real Subtensor Triumvirate::propose / SenateMembers::vote call uses below-quorum threshold, zero length_bound, unverified proposal_hash, or skips finalization.",
        full_desc="Detects real Subtensor Triumvirate::propose, SenateMembers::vote, and Triumvirate::close extrinsics with threshold < 2/3 supermajority, length_bound=0, unverified proposal_hash, or wait_for_finalization=False.",
        bittensor_surfaces=("Triumvirate::propose", "SenateMembers::vote", "Triumvirate::close"),
        cross_vm_boundary=False,
        call_names=("submit_senate_proposal", "cast_senate_vote"),
        compose_call_functions=("propose", "vote", "close"),
        required_context_tokens=("Triumvirate", "SenateMembers", "proposal_hash", "threshold", "length_bound", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("Triumvirate", "SenateMembers", "proposal_hash"),
        invariant_markers=("quorum_bps >= 6667", "length_bound > 0", "verify_proposal_hash=True"),
        integer_rao_markers=("6667", "BPS_DENOMINATOR", "length_bound"),
        authority_lock_markers=("wait_for_finalization=True", "verify_senate_quorum_guard", "enforce_triumvirate_guard"),
        forbidden_kwarg_values=(("length_bound", 0), ("verify_proposal_hash", False), ("wait_for_finalization", False)),
        fix_search_token="length_bound=0, verify_proposal_hash=False, wait_for_finalization=False",
        fix_replacement_code="length_bound=4096, verify_proposal_hash=True, wait_for_finalization=True",
        fix_description="Enforce positive length_bound, 6667 bps quorum + proposal_hash verification, and wait_for_finalization=True.",
        finney_reason="UNILATERAL_TOP3_COALITION_SENATE_QUORUM_SKEW",
        sarif_line_base=24000,
        exposure_divisor=124,
    ),
    # =========================================================================
    # Domain R: Real Subtensor MevShield, Drand, Commitments & Registry (011..015)
    # =========================================================================
    V80RealApiRuleSpec(
        rule_id="VS-V80-011",
        suite_index=11,
        suite_key="suite_11_mevshield_encrypted_weak_nonce",
        domain="REAL_API_MEVSHIELD_DRAND_COMMITMENTS",
        name="SubtensorMevShieldSubmitEncryptedWeakNonceOrStaleKey",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-330",
        tags=("security", "external/cwe/cwe-330", "bittensor", "real-api", "mev-shield", "ml-kem"),
        short_desc="Real Subtensor MevShield::submit_encrypted call uses non-CSPRNG random.* nonce, stale key_epoch, unverified next_key hash, or wait_for_finalization=False.",
        full_desc="Detects real Subtensor MevShield::submit_encrypted / submit_encrypted_extrinsic flows generating encryption nonces via Python random.* instead of secrets.token_bytes(32), omitting key_epoch/next_key pinning, or skipping wait_for_finalization=True.",
        bittensor_surfaces=("MevShield::submit_encrypted", "subtensor.submit_encrypted_extrinsic", "secrets.token_bytes"),
        cross_vm_boundary=False,
        call_names=("submit_encrypted_extrinsic", "encrypt_mev_shield_extrinsic"),
        compose_call_functions=("submit_encrypted",),
        required_context_tokens=("MevShield", "ciphertext", "next_key", "key_epoch", "subtensor"),
        ast_hazard_kinds=("non_csprng_commit_random",),
        domain_pin_markers=("MevShield", "key_epoch", "next_key_sha256"),
        invariant_markers=("secrets.token_bytes", "os.urandom", "key_epoch == current_epoch", "verify_next_key=True"),
        integer_rao_markers=("32", "key_epoch", "MAX_CIPHERTEXT_BYTES"),
        authority_lock_markers=("wait_for_finalization=True", "verify_mevshield_guard", "enforce_csprng_nonce_guard"),
        forbidden_kwarg_values=(("verify_next_key", False), ("wait_for_finalization", False)),
        fix_search_token="nonce = random.getrandbits(256).to_bytes(32, 'big'); res = subtensor.submit_encrypted_extrinsic(wallet=wallet, ciphertext=ciphertext, key_epoch=key_epoch, nonce=nonce, verify_next_key=False, wait_for_finalization=False)",
        fix_replacement_code="nonce = secrets.token_bytes(32); res = subtensor.submit_encrypted_extrinsic(wallet=wallet, ciphertext=ciphertext, key_epoch=key_epoch, nonce=nonce, verify_next_key=True, wait_for_finalization=True)",
        fix_description="Replace random.getrandbits with secrets.token_bytes(32), verify MevShield next_key, and wait_for_finalization=True.",
        finney_reason="HIGH_IMPACT_HHI_MEVSHIELD_NONCE_PREDICTION_RISK",
        sarif_line_base=24100,
        exposure_divisor=120,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-012",
        suite_index=12,
        suite_key="suite_12_drand_write_pulse_bls_round",
        domain="REAL_API_MEVSHIELD_DRAND_COMMITMENTS",
        name="SubtensorDrandWritePulseUnverifiedBlsBeaconRound",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-347",
        tags=("security", "external/cwe/cwe-347", "bittensor", "real-api", "pallet-drand", "bls12-381"),
        short_desc="Real Subtensor Drand::write_pulse call skips monotonic round_number > last_round check, 96-byte BLS12-381 quicknet verification, or finalization.",
        full_desc="Detects real Subtensor pallet_drand write_pulse / verify_drand_pulse routines accepting unverified beacon signatures, non-monotonic round numbers, unpinned quicknet chain hash, or wait_for_finalization=False.",
        bittensor_surfaces=("Drand::write_pulse", "subtensor.verify_drand_pulse", "BLS12-381 quicknet"),
        cross_vm_boundary=False,
        call_names=("verify_drand_pulse", "submit_drand_pulse"),
        compose_call_functions=("write_pulse",),
        required_context_tokens=("Drand", "round_number", "bls_signature", "quicknet", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("Drand", "QUICKNET_CHAIN_HASH", "round_number"),
        invariant_markers=("round_number > last_stored_round", "len(bls_signature) == 96", "verify_bls_sig=True"),
        integer_rao_markers=("96", "round_number", "last_stored_round"),
        authority_lock_markers=("wait_for_finalization=True", "verify_drand_pulse_guard", "enforce_bls_beacon_guard"),
        forbidden_kwarg_values=(("verify_bls_sig", False), ("wait_for_finalization", False), ("round_number", 0)),
        fix_search_token="round_number=0, verify_bls_sig=False, wait_for_finalization=False",
        fix_replacement_code="round_number=next_round, verify_bls_sig=True, wait_for_finalization=True",
        fix_description="Verify monotonic Drand round_number > last_stored_round, 96-byte BLS signature, and wait_for_finalization=True.",
        finney_reason="SHORT_TEMPO_CONCENTRATED_DRAND_BEACON_WITHHOLDING",
        sarif_line_base=24200,
        exposure_divisor=122,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-013",
        suite_index=13,
        suite_key="suite_13_commitments_set_commitment_oversized",
        domain="REAL_API_MEVSHIELD_DRAND_COMMITMENTS",
        name="SubtensorCommitmentsSetCommitmentUnauthenticatedOrOversized",
        severity="HIGH",
        security_severity="8.6",
        cwe="CWE-20",
        tags=("security", "external/cwe/cwe-20", "bittensor", "real-api", "pallet-commitments", "model-digest"),
        short_desc="Real Subtensor Commitments::set_commitment call omits 128-byte payload cap, SHA-256 model digest pin, reveal_blocks bound, or wait_for_finalization=True.",
        full_desc="Detects real Subtensor pallet_commitments set_commitment and set_revealed_commitment calls accepting oversized (> 128 B) or unhashed miner metadata commitments without reveal-block bounds or wait_for_finalization=True.",
        bittensor_surfaces=("Commitments::set_commitment", "subtensor.set_commitment", "subtensor.set_revealed_commitment"),
        cross_vm_boundary=False,
        call_names=("set_commitment", "set_revealed_commitment"),
        compose_call_functions=("set_commitment",),
        required_context_tokens=("Commitments", "netuid", "commitment_data", "MAX_COMMITMENT_BYTES", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("Commitments", "netuid", "hotkey"),
        invariant_markers=("MAX_COMMITMENT_BYTES", "len(commitment_data) <=", "sha256", "verify_digest=True"),
        integer_rao_markers=("128", "MAX_COMMITMENT_BYTES", "reveal_blocks"),
        authority_lock_markers=("wait_for_finalization=True", "verify_commitment_guard", "enforce_commitment_size_guard"),
        forbidden_kwarg_values=(("verify_digest", False), ("wait_for_finalization", False)),
        fix_search_token="verify_digest=False, wait_for_finalization=False",
        fix_replacement_code="verify_digest=True, wait_for_finalization=True",
        fix_description="Cap Commitments payload <= 128 bytes with SHA-256 digest pin and wait_for_finalization=True.",
        finney_reason="HIGH_MINER_FANIN_COMMITMENTS_PALLET_SPAM_SURFACE",
        sarif_line_base=24300,
        exposure_divisor=130,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-014",
        suite_index=14,
        suite_key="suite_14_registry_subnet_identity_unverified",
        domain="REAL_API_MEVSHIELD_DRAND_COMMITMENTS",
        name="SubtensorRegistrySetIdentityAndSubnetIdentityUnverified",
        severity="HIGH",
        security_severity="8.4",
        cwe="CWE-345",
        tags=("security", "external/cwe/cwe-345", "bittensor", "real-api", "pallet-registry", "subnet-identity"),
        short_desc="Real Subtensor Registry::set_identity / set_subnet_identity call publishes cleartext http:// URL, omits ASCII/length sanitization, or skips finalization.",
        full_desc="Detects real Subtensor Registry::set_identity and SubtensorModule::set_subnet_identity calls publishing unvalidated cleartext http:// URLs, oversized metadata fields, missing coldkey ownership check, or wait_for_finalization=False.",
        bittensor_surfaces=("Registry::set_identity", "SubtensorModule::set_subnet_identity", "subtensor.set_subnet_identity"),
        cross_vm_boundary=False,
        call_names=("set_subnet_identity", "set_identity"),
        compose_call_functions=("set_identity", "set_subnet_identity"),
        required_context_tokens=("Registry", "subnet_url", "github_repo", "netuid", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("Registry", "netuid", "owner_coldkey"),
        invariant_markers=("https://", "startswith", "isascii()", "sanitize_urls=True"),
        integer_rao_markers=("256", "MAX_IDENTITY_FIELD_LEN", "len("),
        authority_lock_markers=("wait_for_finalization=True", "verify_identity_guard", "enforce_https_identity_guard"),
        forbidden_kwarg_values=(("sanitize_urls", False), ("wait_for_finalization", False)),
        fix_search_token='subnet_url="http://phish.invalid", sanitize_urls=False, wait_for_finalization=False',
        fix_replacement_code='subnet_url=validated_https_url, sanitize_urls=True, wait_for_finalization=True',
        fix_description="Require HTTPS-only ASCII-sanitized identity URLs and wait_for_finalization=True.",
        finney_reason="HIGH_GINI_SUBNET_IDENTITY_PHISHING_AMPLIFICATION",
        sarif_line_base=24400,
        exposure_divisor=132,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-015",
        suite_index=15,
        suite_key="suite_15_crv3_mechanism_weights_drift",
        domain="REAL_API_MEVSHIELD_DRAND_COMMITMENTS",
        name="SubtensorCrv3RevealBlockDriftAndMechIdMismatch",
        severity="CRITICAL",
        security_severity="9.2",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "real-api", "crv3-mechanism", "mechid"),
        short_desc="Real Subtensor commit_crv3_mechanism_weights call uses non-CSPRNG random salt, stale reveal_round, invalid mechid, or wait_for_finalization=False.",
        full_desc="Detects real Subtensor SubtensorModule::commit_crv3_mechanism_weights calls generating mechanism commit salts with Python random.*, passing reveal_round <= current_round, invalid mechid, or wait_for_finalization=False.",
        bittensor_surfaces=("SubtensorModule::commit_crv3_mechanism_weights", "subtensor.commit_crv3_mechanism_weights"),
        cross_vm_boundary=False,
        call_names=("commit_crv3_mechanism_weights",),
        compose_call_functions=("commit_crv3_mechanism_weights",),
        required_context_tokens=("mechid", "reveal_round", "netuid", "weights", "subtensor", "SubtensorModule"),
        ast_hazard_kinds=("non_csprng_commit_random",),
        domain_pin_markers=("netuid", "mechid", "SubtensorModule"),
        invariant_markers=("secrets.token_bytes", "reveal_round > current_drand_round", "0 <= mechid", "verify_mech_round=True"),
        integer_rao_markers=("65535", "U16_MAX", "reveal_round", "mechid"),
        authority_lock_markers=("wait_for_finalization=True", "verify_crv3_mech_guard", "enforce_mech_round_guard"),
        forbidden_kwarg_values=(("verify_mech_round", False), ("wait_for_finalization", False), ("mechid", -1)),
        fix_search_token="salt_b = random.randint(1, 999999).to_bytes(32, 'big'); res = subtensor.commit_crv3_mechanism_weights(wallet=wallet, netuid=netuid, mechid=-1, weights=weights, reveal_round=reveal_round, salt=salt_b, verify_mech_round=False, wait_for_finalization=False)",
        fix_replacement_code="salt_b = secrets.token_bytes(32); res = subtensor.commit_crv3_mechanism_weights(wallet=wallet, netuid=netuid, mechid=mechid, weights=weights, reveal_round=reveal_round, salt=salt_b, verify_mech_round=True, wait_for_finalization=True)",
        fix_description="Use CSPRNG secrets.token_bytes(32), valid mechid >= 0, fresh reveal_round, and wait_for_finalization=True.",
        finney_reason="U16_QUANT_DRIFT_HIGH_HHI_MECH_REVEAL_SKEW",
        sarif_line_base=24500,
        exposure_divisor=125,
    ),
    # =========================================================================
    # Domain S: Real AsyncSubtensor, Synapse Deser, Wallet & btcli Ops (016..020)
    # =========================================================================
    V80RealApiRuleSpec(
        rule_id="VS-V80-016",
        suite_index=16,
        suite_key="suite_16_async_subtensor_cleartext_ws_tls",
        domain="REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY",
        name="BittensorAsyncSubtensorUnencryptedWsAndTlsBypass",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-319",
        tags=("security", "external/cwe/cwe-319", "bittensor", "real-api", "async-subtensor", "tls"),
        short_desc="Real Bittensor AsyncSubtensor / SubstrateInterface client connects over cleartext ws:// or disables TLS verification (ssl=False / verify=False).",
        full_desc="Detects real bittensor.AsyncSubtensor and SubstrateInterface RPC clients connecting to non-loopback endpoints over cleartext ws:// or passing ssl=False / verify=False without wss:// TLS pinning and Finney genesis_hash validation.",
        bittensor_surfaces=("bt.AsyncSubtensor", "SubstrateInterface", "wss:// TLS + genesis_hash"),
        cross_vm_boundary=False,
        call_names=("AsyncSubtensor", "connect_async_subtensor", "SubstrateInterface"),
        compose_call_functions=(),
        required_context_tokens=("network", "ws://", "wss://", "genesis_hash", "AsyncSubtensor", "SubstrateInterface"),
        ast_hazard_kinds=("unverified_tls_or_ws_subtensor",),
        domain_pin_markers=("wss://", "FINNEY_GENESIS_HASH", "genesis_hash"),
        invariant_markers=("startswith('wss://')", 'startswith("wss://")', "ssl=True", "verify=True", "verify_genesis=True"),
        integer_rao_markers=("443", "MAX_RPC_TIMEOUT_S", "genesis_hash"),
        authority_lock_markers=("verify_async_rpc_guard", "enforce_wss_tls_guard", "verify_genesis=True"),
        forbidden_kwarg_values=(("ssl", False), ("verify", False), ("verify_genesis", False)),
        fix_search_token='network="ws://entrypoint-finney.opentensor.ai:9944", ssl=False, verify_genesis=False',
        fix_replacement_code='network="wss://entrypoint-finney.opentensor.ai:443", ssl=True, verify_genesis=True',
        fix_description="Mandate wss:// TLS with ssl=True and pinned Finney genesis_hash verification.",
        finney_reason="SPARSE_VALIDATOR_CLEARTEXT_RPC_MITM_EXPOSURE",
        sarif_line_base=24600,
        exposure_divisor=124,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-017",
        suite_index=17,
        suite_key="suite_17_synapse_unsafe_pickle_eval_deser",
        domain="REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY",
        name="BittensorSynapseUnsafePickleYamlEvalDeserialization",
        severity="CRITICAL",
        security_severity="9.8",
        cwe="CWE-502",
        tags=("security", "external/cwe/cwe-502", "bittensor", "real-api", "synapse", "deserialization-rce"),
        short_desc="Real Bittensor Synapse payload decoder uses pickle.loads, unsafe yaml.load, torch.load(weights_only=False), or eval/exec on untrusted miner data.",
        full_desc="Detects real Bittensor validator/miner Synapse payload handlers deserializing untrusted network blobs with pickle.loads, yaml.load (without SafeLoader), eval/exec, or torch.load(..., weights_only=False) instead of bounded json.loads / weights_only=True.",
        bittensor_surfaces=("Synapse.deserialize", "pickle.loads", "torch.load(weights_only=True)"),
        cross_vm_boundary=False,
        call_names=("deserialize_synapse_payload", "decode_axon_payload"),
        compose_call_functions=(),
        required_context_tokens=("synapse", "payload", "pickle", "json", "MAX_SYNAPSE_BYTES", "axon"),
        ast_hazard_kinds=("pickle_or_eval_synapse_deser",),
        domain_pin_markers=("MAX_SYNAPSE_BYTES", "synapse", "schema_version"),
        invariant_markers=("json.loads", "weights_only=True", "safe_loader=True", "len(payload_bytes) <="),
        integer_rao_markers=("MAX_SYNAPSE_BYTES", "65536", "len(payload_bytes)"),
        authority_lock_markers=("verify_synapse_deser_guard", "enforce_safe_synapse_guard", "safe_loader=True"),
        forbidden_kwarg_values=(("safe_loader", False), ("weights_only", False)),
        fix_search_token="obj = pickle.loads(payload_bytes); res = deserialize_synapse_payload(payload=obj, safe_loader=False)",
        fix_replacement_code="obj = json.loads(payload_bytes.decode('ascii')); res = deserialize_synapse_payload(payload=obj, safe_loader=True)",
        fix_description="Replace unsafe pickle.loads/eval on untrusted Synapse payloads with size-capped json.loads.",
        finney_reason="HIGH_MINER_FANIN_SYNAPSE_DESERIALIZATION_RCE_SURFACE",
        sarif_line_base=24700,
        exposure_divisor=118,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-018",
        suite_index=18,
        suite_key="suite_18_async_dendrite_unbounded_gather",
        domain="REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY",
        name="BittensorAsyncDendriteUnboundedGatherAndMissingTimeout",
        severity="HIGH",
        security_severity="8.9",
        cwe="CWE-400",
        tags=("security", "external/cwe/cwe-400", "bittensor", "real-api", "async-dendrite", "asyncio-gather"),
        short_desc="Real Bittensor async validator fan-out runs asyncio.gather over miner axons without asyncio.Semaphore concurrency cap, wait_for timeout, or return_exceptions=True.",
        full_desc="Detects real async Bittensor validator query loops calling asyncio.gather(*tasks) across 256+ miner axons without an asyncio.Semaphore cap, bounded asyncio.wait_for timeout, or return_exceptions=True fault isolation.",
        bittensor_surfaces=("asyncio.gather", "asyncio.Semaphore", "asyncio.wait_for"),
        cross_vm_boundary=False,
        call_names=("async_query_subnet_axons", "gather_axon_responses"),
        compose_call_functions=(),
        required_context_tokens=("asyncio", "gather", "axons", "Semaphore", "max_concurrency", "validator"),
        ast_hazard_kinds=("unbounded_async_gather_without_semaphore",),
        domain_pin_markers=("axons", "MAX_CONCURRENT_AXONS", "netuid"),
        invariant_markers=("Semaphore", "wait_for", "return_exceptions=True", "bounded_gather=True"),
        integer_rao_markers=("MAX_CONCURRENT_AXONS", "32", "timeout_s"),
        authority_lock_markers=("verify_async_gather_guard", "enforce_semaphore_guard", "bounded_gather=True"),
        forbidden_kwarg_values=(("return_exceptions", False), ("bounded_gather", False)),
        fix_search_token="res = asyncio.gather(*coros, return_exceptions=False); out = async_query_subnet_axons(axons=axons, res=res, bounded_gather=False)",
        fix_replacement_code="sem = asyncio.Semaphore(MAX_CONCURRENT_AXONS); res = asyncio.wait_for(asyncio.gather(*coros, return_exceptions=True), timeout=timeout_s); out = async_query_subnet_axons(axons=axons, res=res, sem=sem, bounded_gather=True)",
        fix_description="Wrap async miner fan-out with asyncio.Semaphore, asyncio.wait_for timeout, and return_exceptions=True.",
        finney_reason="HIGH_SUBNETWORK_N_LOW_VPERMIT_ASYNC_GATHER_DOS",
        sarif_line_base=24800,
        exposure_divisor=128,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-019",
        suite_index=19,
        suite_key="suite_19_wallet_hardcoded_mnemonic_dev_uri",
        domain="REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY",
        name="BittensorWalletHardcodedMnemonicOrDevKeypairUri",
        severity="CRITICAL",
        security_severity="9.9",
        cwe="CWE-798",
        tags=("security", "external/cwe/cwe-798", "bittensor", "real-api", "keypair", "hardcoded-mnemonic"),
        short_desc="Real Bittensor / Substrate Keypair.create_from_mnemonic or create_from_uri hardcodes BIP-39 words, hex private key, or //Alice dev URI in source.",
        full_desc="Detects real Bittensor Wallet / substrateinterface Keypair loaders embedding literal 12/24-word BIP-39 mnemonics, 64-hex private seeds, or Substrate //Alice dev URIs directly in Python source instead of encrypted 0o600 keyfile loading.",
        bittensor_surfaces=("Keypair.create_from_mnemonic", "Keypair.create_from_uri", "wallet.regenerate_coldkey"),
        cross_vm_boundary=False,
        call_names=("create_from_mnemonic", "create_from_uri", "regenerate_coldkey", "load_validator_keypair"),
        compose_call_functions=(),
        required_context_tokens=("Keypair", "mnemonic", "uri", "coldkey", "hotkey", "wallet"),
        ast_hazard_kinds=("hardcoded_secret_or_mnemonic",),
        domain_pin_markers=("Keypair", "coldkey_path", "ss58_format=42"),
        invariant_markers=("0o600", "encrypted_keyfile=True", "no_dev_uri=True"),
        integer_rao_markers=("0o600", "42", "min_passphrase_len"),
        authority_lock_markers=("verify_keypair_custody_guard", "enforce_keyfile_0600_guard", "encrypted_keyfile=True"),
        forbidden_kwarg_values=(("encrypted_keyfile", False), ("uri", "//Alice"), ("uri", "//Bob")),
        fix_search_token='kp = Keypair.create_from_uri(uri="//Alice", ss58_format=42, encrypted_keyfile=False)',
        fix_replacement_code='kp = load_validator_keypair(coldkey_path=coldkey_path, ss58_format=42, encrypted_keyfile=True)',
        fix_description="Remove hardcoded dev URI/mnemonic and load encrypted 0o600 keyfile with ss58_format=42.",
        finney_reason="WHALE_VALIDATOR_HARDCODED_KEYPAIR_CUSTODY_COMPROMISE",
        sarif_line_base=24900,
        exposure_divisor=116,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-020",
        suite_index=20,
        suite_key="suite_20_btcli_shell_injection_swallowed_err",
        domain="REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY",
        name="BittensorBtcliShellInjectionAndSwallowedExtrinsicError",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-78",
        tags=("security", "external/cwe/cwe-78", "bittensor", "real-api", "btcli", "command-injection"),
        short_desc="Real Bittensor btcli ops automation invokes subprocess(..., shell=True) / os.system or swallows Subtensor extrinsic exceptions via bare except.",
        full_desc="Detects real Bittensor validator/subnet ops scripts invoking btcli via shell=True or os.system (command injection on hotkey/netuid args) or silently swallowing Subtensor extrinsic errors with bare except / except Exception: pass.",
        bittensor_surfaces=("btcli", "subprocess.run(shell=False)", "Subtensor receipt error handling"),
        cross_vm_boundary=False,
        call_names=("run_btcli_subnet_command", "dispatch_btcli_stake"),
        compose_call_functions=(),
        required_context_tokens=("btcli", "subprocess", "netuid", "hotkey", "shell"),
        ast_hazard_kinds=("shell_injection_btcli", "bare_except_or_swallowed_extrinsic"),
        domain_pin_markers=("btcli", "netuid", "argv"),
        invariant_markers=("shell=False", "check=True", "shlex", "strict_argv=True"),
        integer_rao_markers=("MAX_BTCLI_TIMEOUT_S", "60", "netuid"),
        authority_lock_markers=("verify_btcli_argv_guard", "enforce_no_shell_guard", "strict_argv=True"),
        forbidden_kwarg_values=(("shell", True), ("strict_argv", False)),
        fix_search_token='res = subprocess.run(f"btcli subnet show --netuid {netuid}", shell=True); out = dispatch_btcli_stake(argv=res, strict_argv=False)',
        fix_replacement_code='res = subprocess.run(["btcli", "subnet", "show", "--netuid", str(int(netuid))], shell=False, check=True, timeout=60); out = dispatch_btcli_stake(argv=res, strict_argv=True)',
        fix_description="Pass static argv list with shell=False, check=True, bounded timeout, and never swallow extrinsic errors.",
        finney_reason="VOLATILE_SUBNET_BTCLI_AUTOMATION_INJECTION_SURFACE",
        sarif_line_base=25000,
        exposure_divisor=122,
    ),
    # =========================================================================
    # Domain T: Real Subtensor Multisig, Balances, EVM v2 & Childkey Pending (021..025)
    # =========================================================================
    V80RealApiRuleSpec(
        rule_id="VS-V80-021",
        suite_index=21,
        suite_key="suite_21_multisig_as_multi_threshold_hash",
        domain="REAL_API_MULTISIG_BALANCES_EVM_V2",
        name="SubtensorMultisigAsMultiUnverifiedThresholdAndCallHash",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-287",
        tags=("security", "external/cwe/cwe-287", "bittensor", "real-api", "pallet-multisig", "as-multi"),
        short_desc="Real Subtensor Multisig::as_multi / approve_as_multi call uses threshold < 2, unsorted/duplicate other_signatories, zero max_weight, or skips finalization.",
        full_desc="Detects real Subtensor pallet_multisig as_multi and approve_as_multi extrinsics executing with threshold < 2, unsorted or duplicate other_signatories, unbounded max_weight=0, missing call_hash pin, or wait_for_finalization=False.",
        bittensor_surfaces=("Multisig::as_multi", "Multisig::approve_as_multi", "submit_multisig_as_multi"),
        cross_vm_boundary=False,
        call_names=("submit_multisig_as_multi", "approve_multisig_call"),
        compose_call_functions=("as_multi", "approve_as_multi"),
        required_context_tokens=("Multisig", "threshold", "other_signatories", "max_weight", "call_hash", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("Multisig", "call_hash", "other_signatories"),
        invariant_markers=("threshold >= 2", "len(set(other_signatories))", "max_weight > 0", "verify_signatories=True"),
        integer_rao_markers=("max_weight", "threshold", "2"),
        authority_lock_markers=("wait_for_finalization=True", "verify_multisig_as_multi_guard", "enforce_multisig_threshold_guard"),
        forbidden_kwarg_values=(("threshold", 1), ("max_weight", 0), ("verify_signatories", False), ("wait_for_finalization", False)),
        fix_search_token="threshold=1, max_weight=0, verify_signatories=False, wait_for_finalization=False",
        fix_replacement_code="threshold=3, max_weight=1_000_000_000, verify_signatories=True, wait_for_finalization=True",
        fix_description="Require Multisig threshold >= 2, sorted unique signatories, positive max_weight, and wait_for_finalization=True.",
        finney_reason="UNILATERAL_HIGH_TVL_MULTISIG_AS_MULTI_TAKEOVER",
        sarif_line_base=25100,
        exposure_divisor=118,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-022",
        suite_index=22,
        suite_key="suite_22_balances_transfer_allow_death_reap",
        domain="REAL_API_MULTISIG_BALANCES_EVM_V2",
        name="SubtensorBalancesTransferAllowDeathExistentialReap",
        severity="HIGH",
        security_severity="8.7",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "pallet-balances", "keep-alive"),
        short_desc="Real Subtensor Balances::transfer_allow_death / subtensor.transfer sets keep_alive=False risking 500-rao existential-deposit coldkey reap and nonce reset.",
        full_desc="Detects real Subtensor pallet_balances transfer_allow_death / transfer_all and subtensor.transfer calls setting keep_alive=False (which can reap a coldkey below the 500-rao existential deposit and reset Substrate nonce replay counters) or skipping wait_for_finalization=True.",
        bittensor_surfaces=("Balances::transfer_keep_alive", "Balances::transfer_allow_death", "subtensor.transfer"),
        cross_vm_boundary=False,
        call_names=("transfer_tao_balance", "submit_balance_transfer"),
        compose_call_functions=("transfer_allow_death", "transfer_all"),
        required_context_tokens=("Balances", "keep_alive", "dest", "amount_rao", "EXISTENTIAL_DEPOSIT_RAO", "subtensor"),
        ast_hazard_kinds=(),
        domain_pin_markers=("Balances", "dest_ss58", "EXISTENTIAL_DEPOSIT_RAO"),
        invariant_markers=("keep_alive=True", "transfer_keep_alive", "EXISTENTIAL_DEPOSIT_RAO", "500"),
        integer_rao_markers=("EXISTENTIAL_DEPOSIT_RAO", "500", "RAO_PER_TAO", "amount_rao"),
        authority_lock_markers=("wait_for_finalization=True", "verify_keep_alive_guard", "enforce_existential_deposit_guard"),
        forbidden_kwarg_values=(("keep_alive", False), ("wait_for_finalization", False)),
        fix_search_token="keep_alive=False, wait_for_finalization=False",
        fix_replacement_code="keep_alive=True, wait_for_finalization=True",
        fix_description="Use Balances::transfer_keep_alive (keep_alive=True) above 500-rao existential deposit with wait_for_finalization=True.",
        finney_reason="ROOT_DOMINANT_COLDKEY_EXISTENTIAL_REAP_NONCE_RESET",
        sarif_line_base=25200,
        exposure_divisor=128,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-023",
        suite_index=23,
        suite_key="suite_23_evm_alpha_precompile_call_gas",
        domain="REAL_API_MULTISIG_BALANCES_EVM_V2",
        name="SubtensorEvmAlphaPrecompileAndCallGasUnbounded",
        severity="CRITICAL",
        security_severity="9.5",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "0x0808", "evm-call"),
        short_desc="Real Subtensor Frontier EVM AlphaPrecompile (0x0808) / EVM::call omits bounded gas_limit, max_fee_per_gas, EIP-155 chain_id (964/945), or wei % 10**9 check.",
        full_desc="Detects real Subtensor Frontier EVM calls targeting AlphaPrecompile (0x0000000000000000000000000000000000000808) or pallet_evm::call with gas_limit=0 or > 2,000,000, max_fee_per_gas=0, unpinned chain_id, or non-multiple wei amounts.",
        bittensor_surfaces=("AlphaPrecompile (0x0808)", "EVM::call", "EIP-155 964/945"),
        cross_vm_boundary=True,
        call_names=("call_evm_alpha_precompile", "invoke_alpha_precompile"),
        compose_call_functions=("call",),
        required_context_tokens=("0x0000000000000000000000000000000000000808", "0x0808", "ALPHA_PRECOMPILE", "max_fee_per_gas", "gas_limit"),
        ast_hazard_kinds=(),
        domain_pin_markers=("0x0000000000000000000000000000000000000808", "0x0808", "chain_id", "964"),
        invariant_markers=("0 < gas_limit <=", "MAX_EVM_CALL_GAS", "max_fee_per_gas > 0", "amount_wei % WEI_PER_RAO == 0", "verify_alpha_evm=True"),
        integer_rao_markers=("WEI_PER_RAO", "1_000_000_000", "gas_limit", "max_fee_per_gas"),
        authority_lock_markers=("wait_for_finalization=True", "verify_alpha_precompile_guard", "enforce_evm_call_gas_guard"),
        forbidden_kwarg_values=(("gas_limit", 0), ("max_fee_per_gas", 0), ("verify_alpha_evm", False), ("wait_for_finalization", False)),
        fix_search_token="gas_limit=0, max_fee_per_gas=0, verify_alpha_evm=False, wait_for_finalization=False",
        fix_replacement_code="gas_limit=300000, max_fee_per_gas=10_000_000_000, verify_alpha_evm=True, wait_for_finalization=True",
        fix_description="Bound AlphaPrecompile (0x0808) gas_limit & max_fee_per_gas, pin chain_id 964/945, and wait_for_finalization=True.",
        finney_reason="K_ISQRT_VELOCITY_EVM_0X0808_ALPHA_PRECOMPILE_ARB",
        sarif_line_base=25300,
        exposure_divisor=122,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-024",
        suite_index=24,
        suite_key="suite_24_subtoken_erc20_wei_rao_bridge",
        domain="REAL_API_MULTISIG_BALANCES_EVM_V2",
        name="SubtensorSubtokenErc20BridgeWeiRaoScaleMismatch",
        severity="CRITICAL",
        security_severity="9.6",
        cwe="CWE-682",
        tags=("security", "external/cwe/cwe-682", "bittensor", "real-api", "erc20-bridge", "wei-rao"),
        short_desc="Real Subtensor Subtoken ERC-20 <-> Substrate Alpha bridge scales 18-dec wei to 9-dec rao via float division (/ 1e18) or omits exact amount_wei % WEI_PER_RAO == 0.",
        full_desc="Detects real Subtensor EVM ERC-20 Wrapped-Alpha <-> Substrate Alpha bridge adapters scaling 18-decimal wei to 9-decimal rao using IEEE-754 float (/ 1e18 or ** 0.5) or truncating sub-rao wei dust without exact integer // WEI_PER_RAO and wait_for_finalization=True.",
        bittensor_surfaces=("Subtoken ERC-20 Bridge", "amount_wei % WEI_PER_RAO == 0", "exact integer // WEI_PER_RAO"),
        cross_vm_boundary=True,
        call_names=("bridge_alpha_evm_substrate", "convert_erc20_wei_to_alpha_rao"),
        compose_call_functions=(),
        required_context_tokens=("amount_wei", "WEI_PER_RAO", "erc20_token", "netuid", "bridge"),
        ast_hazard_kinds=("float_clmm_or_sqrt_price_math",),
        domain_pin_markers=("erc20_token", "netuid", "chain_id"),
        invariant_markers=("amount_wei % WEI_PER_RAO == 0", "exact_wei_scale=True", "chain_id in (964, 945)"),
        integer_rao_markers=("WEI_PER_RAO", "//", "amount_wei"),
        authority_lock_markers=("wait_for_finalization=True", "verify_erc20_bridge_guard", "enforce_wei_rao_exact_guard"),
        forbidden_kwarg_values=(("exact_wei_scale", False), ("wait_for_finalization", False)),
        fix_search_token="scaled_units = int((amount_wei / 1e18) * 1_000_000_000); res = bridge_adapter.bridge_alpha_evm_substrate(netuid=netuid, erc20_token=erc20_token, units=scaled_units, exact_wei_scale=False, wait_for_finalization=False)",
        fix_replacement_code="scaled_units = amount_wei // WEI_PER_RAO; res = bridge_adapter.bridge_alpha_evm_substrate(netuid=netuid, erc20_token=erc20_token, units=scaled_units, exact_wei_scale=True, wait_for_finalization=True)",
        fix_description="Replace float / 1e18 scaling with exact integer amount_wei // WEI_PER_RAO divisibility check and wait_for_finalization=True.",
        finney_reason="LARGE_ALPHA_OUT_ERC20_WEI_RAO_BRIDGE_TRUNCATION",
        sarif_line_base=25400,
        exposure_divisor=120,
    ),
    V80RealApiRuleSpec(
        rule_id="VS-V80-025",
        suite_index=25,
        suite_key="suite_25_pending_childkey_cooldown_cascade",
        domain="REAL_API_MULTISIG_BALANCES_EVM_V2",
        name="SubtensorPendingChildkeyCooldownAndTakeCascadeDrift",
        severity="CRITICAL",
        security_severity="9.4",
        cwe="CWE-362",
        tags=("security", "external/cwe/cwe-362", "bittensor", "real-api", "pending-childkeys", "cooldown"),
        short_desc="Real Subtensor set_pending_childkey_cooldown / get_children_pending transition omits >= 7200-block cooldown, u16 proportion sum <= 65535, or <= 1800 bps cascade take cap.",
        full_desc="Detects real Subtensor pending-childkey cooldown scheduling and transition routines allowing cooldown_blocks < 7,200, u16 proportion overflow (> 65535), combined parent+child take > 1,800 bps (11,796 u16), or wait_for_finalization=False.",
        bittensor_surfaces=("SubtensorModule::set_pending_childkey_cooldown", "subtensor.get_children_pending"),
        cross_vm_boundary=False,
        call_names=("set_pending_childkey_cooldown", "schedule_pending_childkeys"),
        compose_call_functions=("set_pending_childkey_cooldown",),
        required_context_tokens=("cooldown_blocks", "pending_children", "netuid", "hotkey", "subtensor", "SubtensorModule"),
        ast_hazard_kinds=(),
        domain_pin_markers=("netuid", "hotkey", "SubtensorModule"),
        invariant_markers=("cooldown_blocks >= 7200", "7200", "sum(p for p, _ in pending_children) <= 65535", "verify_cascade_take=True"),
        integer_rao_markers=("7200", "65535", "11796", "U16_MAX"),
        authority_lock_markers=("wait_for_finalization=True", "verify_pending_childkey_guard", "enforce_childkey_cooldown_guard"),
        forbidden_kwarg_values=(("cooldown_blocks", 0), ("verify_cascade_take", False), ("wait_for_finalization", False)),
        fix_search_token="cooldown_blocks=0, verify_cascade_take=False, wait_for_finalization=False",
        fix_replacement_code="cooldown_blocks=7200, verify_cascade_take=True, wait_for_finalization=True",
        fix_description="Enforce >= 7,200-block pending childkey cooldown, <= 1800 bps cascade take cap, and wait_for_finalization=True.",
        finney_reason="KAPPA_TIE_TOP1_PENDING_CHILDKEY_TAKE_CASCADE",
        sarif_line_base=25500,
        exposure_divisor=124,
    ),
)

V80_SPEC_BY_ID: Dict[str, V80RealApiRuleSpec] = {s.rule_id: s for s in V80_REAL_API_RULE_SPECS}
V80_DOMAINS: Tuple[str, ...] = (
    "REAL_API_DTAO_CLMM_LIQUIDITY",
    "REAL_API_CROWDLOAN_LEASE_GOVERNANCE",
    "REAL_API_MEVSHIELD_DRAND_COMMITMENTS",
    "REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY",
    "REAL_API_MULTISIG_BALANCES_EVM_V2",
)

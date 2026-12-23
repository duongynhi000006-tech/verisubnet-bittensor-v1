#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V1 (Bittensor Verifiable Inference & Anti-Collusion Subnet) -- Fixed-Point Subtensor
Yuma Consensus Engine with Kappa (0.50) Stake-Weighted Quantile Weight-Clipping, Liquid Alpha
(0.70..0.90) Consensus-Adaptive EMA Bonds, Validator Trust & Dividends, Miner Consensus &
Incentives, and Largest-Remainder Exact 0-Rao TAO Emission Apportionment (18% Owner / 41%
Validators / 41% Miners).

100% Pure Python 3.10+ stdlib (zero assert statements, zero bare except, zero control-flow jumps in finally).
"""

import sys

sys.dont_write_bytecode = True

from typing import Any, Dict, List, Sequence, Tuple

from verisubnet_security import (
    BPS_DENOMINATOR,
    KAPPA_U16,
    LIQUID_ALPHA_HIGH_BPS,
    LIQUID_ALPHA_LOW_BPS,
    MINER_INCENTIVES_BPS,
    OWNER_CUT_BPS,
    U16_MAX,
    VALIDATOR_DIVIDENDS_BPS,
    verify_tempo_rao_emission_conservation,
    verify_validator_stake_permit,
)

FIXED_SCALE = 1_000_000_000


def _apportion_exact_rao(pool_rao: int, numerators: Sequence[int]) -> List[int]:
    """
    Deterministic Hamilton / Largest-Remainder integer apportionment guaranteeing:
      sum(allocations) == pool_rao (0-rao rounding drift),
      with ties broken deterministically by larger numerator, then lower UID index.
    """
    n = len(numerators)
    if n == 0:
        if pool_rao != 0:
            raise ValueError("Cannot apportion non-zero rao pool across 0 recipients")
        return []
    if pool_rao == 0:
        return [0] * n

    total_num = sum(numerators)
    if total_num <= 0:
        base_q = pool_rao // n
        rem = pool_rao - base_q * n
        return [base_q + (1 if idx < rem else 0) for idx in range(n)]

    floors: List[int] = []
    remainders: List[Tuple[int, int, int]] = []
    allocated = 0
    for idx, w in enumerate(numerators):
        prod = pool_rao * w
        q = prod // total_num
        r = prod - q * total_num
        floors.append(q)
        allocated += q
        # Sort key descending on remainder r, descending on weight w, ascending on idx (-idx)
        remainders.append((r, w, -idx))

    shortfall = pool_rao - allocated
    if shortfall > 0:
        remainders.sort(reverse=True)
        for k in range(shortfall):
            _, _, neg_idx = remainders[k]
            floors[-neg_idx] += 1

    return floors


def compute_stake_weighted_kappa_clip_threshold(
    validator_stakes_rao: Sequence[int],
    column_weights_u16: Sequence[int],
    kappa_u16: int = KAPPA_U16,
) -> int:
    """
    Computes the Subtensor Yuma stake-weighted (1 - kappa) consensus weight floor W_bar_j:
    the highest weight supported by strictly more than kappa (~50%) of total active validator stake.
    Any minority cartel (< 50% stake) inflating its own cabal miner to U16_MAX while >= 50% honest
    stake assigns 0 gets clipped straight down to W_bar_j = 0!
    """
    total_stake = sum(validator_stakes_rao)
    if total_stake <= 0:
        return 0

    # Required cumulative stake from highest weight downward: > kappa fraction of total_stake
    # Using exact integer threshold: cum_stake * U16_MAX > total_stake * kappa_u16
    threshold_lhs = total_stake * kappa_u16
    pairs = sorted(
        zip(column_weights_u16, validator_stakes_rao),
        key=lambda item: item[0],
        reverse=True,
    )
    cum_stake = 0
    for w_val, st_val in pairs:
        cum_stake += st_val
        if cum_stake * U16_MAX > threshold_lhs:
            return int(w_val)
    return int(pairs[-1][0])


def run_yuma_consensus_tempo(
    validator_stakes_rao: Sequence[int],
    weight_matrix_u16: Sequence[Sequence[int]],
    prev_bonds_e9: Sequence[Sequence[int]] | None,
    tempo_emission_rao: int,
    kappa_u16: int = KAPPA_U16,
    liquid_alpha_enabled: bool = True,
) -> Dict[str, Any]:
    """
    Executes one full Subtensor Yuma Consensus tempo over N_V validators and N_M miners:
      1. Validates active validator permit stakes & normalizes each validator's row weights;
      2. Computes per-miner kappa (~0.50) stake-weighted consensus threshold W_bar_j;
      3. Clips outlier/colluding weights W_clipped[i][j] = min(W_norm[i][j], W_bar[j]);
      4. Computes pre-clip rank R_j, clipped consensus weight C_j, miner trust T_j,
         validator trust V_i = sum_j W_clipped[i][j] / sum_j W_norm[i][j];
      5. Updates Liquid-Alpha EMA bonds B_ij^(t) = alpha_j * B_ij^(t-1) + (1 - alpha_j) * B_inst_ij;
      6. Apportions exact 18% Subnet Owner / 41% Validator Dividends / 41% Miner Incentives
         with 0-rao conservation drift.
    """
    n_val = len(validator_stakes_rao)
    if n_val == 0 or len(weight_matrix_u16) != n_val:
        raise ValueError("Invalid validator dimensions in Yuma Consensus")
    n_min = len(weight_matrix_u16[0])
    if n_min == 0:
        raise ValueError("Invalid miner dimension in Yuma Consensus")

    for st in validator_stakes_rao:
        verify_validator_stake_permit(st)

    total_stake_rao = sum(validator_stakes_rao)
    stake_norm_e9 = [
        (st * FIXED_SCALE) // total_stake_rao for st in validator_stakes_rao
    ]

    # Row-normalize each validator's weight vector to U16_MAX so no validator gains extra vote mass
    w_norm_u16: List[List[int]] = []
    for row in weight_matrix_u16:
        if len(row) != n_min:
            raise ValueError("Ragged weight matrix row in Yuma Consensus")
        r_sum = sum(row)
        if r_sum <= 0:
            w_norm_u16.append([0] * n_min)
        else:
            w_norm_u16.append([(int(v) * U16_MAX) // r_sum for v in row])

    # Per-miner kappa consensus floor W_bar_j & weight clipping
    w_bar_u16: List[int] = []
    for j in range(n_min):
        col = [w_norm_u16[i][j] for i in range(n_val)]
        w_bar_u16.append(
            compute_stake_weighted_kappa_clip_threshold(validator_stakes_rao, col, kappa_u16)
        )

    w_clipped_u16: List[List[int]] = [
        [min(w_norm_u16[i][j], w_bar_u16[j]) for j in range(n_min)] for i in range(n_val)
    ]

    # Validator trust V_i in [0, FIXED_SCALE]: penalizes colluding validators whose weights were clipped!
    validator_trust_e9: List[int] = []
    clipped_cells_count = 0
    for i in range(n_val):
        raw_row_sum = sum(w_norm_u16[i])
        clip_row_sum = sum(w_clipped_u16[i])
        for j in range(n_min):
            if w_clipped_u16[i][j] < w_norm_u16[i][j]:
                clipped_cells_count += 1
        if raw_row_sum <= 0:
            validator_trust_e9.append(0)
        else:
            validator_trust_e9.append((clip_row_sum * FIXED_SCALE) // raw_row_sum)

    # Pre-clip rank R_j and post-clip consensus miner score C_j (incentive numerator)
    pre_clip_rank_e9: List[int] = []
    clipped_incentive_num_e9: List[int] = []
    miner_trust_e9: List[int] = []
    for j in range(n_min):
        r_acc = 0
        c_acc = 0
        for i in range(n_val):
            r_acc += stake_norm_e9[i] * w_norm_u16[i][j]
            c_acc += stake_norm_e9[i] * w_clipped_u16[i][j]
        r_j = r_acc // U16_MAX
        c_j = c_acc // U16_MAX
        pre_clip_rank_e9.append(r_j)
        clipped_incentive_num_e9.append(c_j)
        miner_trust_e9.append((c_j * FIXED_SCALE) // r_j if r_j > 0 else 0)

    # Instantaneous stake-clipped bond matrix B_inst_ij & Liquid-Alpha EMA Bonds B_ij^(t)
    max_c = max(clipped_incentive_num_e9) if any(clipped_incentive_num_e9) else 1
    bonds_e9: List[List[int]] = [[0] * n_min for _ in range(n_val)]
    for j in range(n_min):
        col_denom = sum(stake_norm_e9[i] * w_clipped_u16[i][j] for i in range(n_val))
        # Liquid alpha adapts between alpha_low (0.70) and alpha_high (0.90) by consensus strength
        if liquid_alpha_enabled:
            c_ratio_bps = (clipped_incentive_num_e9[j] * BPS_DENOMINATOR) // max(1, max_c)
            alpha_bps = LIQUID_ALPHA_LOW_BPS + (
                (LIQUID_ALPHA_HIGH_BPS - LIQUID_ALPHA_LOW_BPS) * c_ratio_bps
            ) // BPS_DENOMINATOR
        else:
            alpha_bps = LIQUID_ALPHA_HIGH_BPS

        for i in range(n_val):
            inst_b = (
                ((stake_norm_e9[i] * w_clipped_u16[i][j]) * FIXED_SCALE) // col_denom
                if col_denom > 0
                else 0
            )
            if prev_bonds_e9 is None:
                bonds_e9[i][j] = inst_b
            else:
                prev_b = int(prev_bonds_e9[i][j])
                bonds_e9[i][j] = (
                    alpha_bps * prev_b + (BPS_DENOMINATOR - alpha_bps) * inst_b
                ) // BPS_DENOMINATOR

    # Validator dividend numerators D_i = sum_j B_ij * I_j
    total_c = sum(clipped_incentive_num_e9)
    miner_incentive_norm_e9 = [
        (c_j * FIXED_SCALE) // total_c if total_c > 0 else 0
        for c_j in clipped_incentive_num_e9
    ]
    dividend_num_e9: List[int] = []
    for i in range(n_val):
        d_acc = 0
        for j in range(n_min):
            d_acc += (bonds_e9[i][j] * miner_incentive_norm_e9[j]) // FIXED_SCALE
        dividend_num_e9.append(d_acc)

    # Exact 18% / 41% / 41% rao emission split with 0-rao conservation drift
    owner_cut_rao = (tempo_emission_rao * OWNER_CUT_BPS) // BPS_DENOMINATOR
    validator_pool_rao = (tempo_emission_rao * VALIDATOR_DIVIDENDS_BPS) // BPS_DENOMINATOR
    miner_pool_rao = tempo_emission_rao - owner_cut_rao - validator_pool_rao
    if MINER_INCENTIVES_BPS != 4_100:
        raise ValueError("Unexpected MINER_INCENTIVES_BPS constant")

    validator_dividends_rao = _apportion_exact_rao(validator_pool_rao, dividend_num_e9)
    miner_incentives_rao = _apportion_exact_rao(miner_pool_rao, clipped_incentive_num_e9)

    verify_tempo_rao_emission_conservation(
        owner_cut_rao,
        validator_dividends_rao,
        miner_incentives_rao,
        tempo_emission_rao,
    )

    return {
        "bonds_e9": bonds_e9,
        "clipped_cells_count": clipped_cells_count,
        "clipped_weights_u16": w_clipped_u16,
        "kappa_clip_thresholds_u16": w_bar_u16,
        "miner_incentives_rao": miner_incentives_rao,
        "miner_trust_e9": miner_trust_e9,
        "owner_cut_rao": owner_cut_rao,
        "pre_clip_rank_e9": pre_clip_rank_e9,
        "tempo_emission_rao": tempo_emission_rao,
        "validator_dividends_rao": validator_dividends_rao,
        "validator_trust_e9": validator_trust_e9,
    }


def run_naive_unclipped_baseline_tempo(
    validator_stakes_rao: Sequence[int],
    weight_matrix_u16: Sequence[Sequence[int]],
    tempo_emission_rao: int,
) -> Dict[str, Any]:
    """
    Unclipped naive stake-weighted baseline (no kappa clipping): demonstrates how a 30%-stake
    self-dealing validator-miner cartel siphons ~30% of miner incentives when kappa clipping is absent.
    """
    n_val = len(validator_stakes_rao)
    n_min = len(weight_matrix_u16[0])
    total_stake = sum(validator_stakes_rao)
    stake_norm_e9 = [(st * FIXED_SCALE) // total_stake for st in validator_stakes_rao]

    w_norm_u16: List[List[int]] = []
    for row in weight_matrix_u16:
        r_sum = sum(row)
        w_norm_u16.append([(int(v) * U16_MAX) // r_sum for v in row] if r_sum > 0 else [0] * n_min)

    raw_rank_e9: List[int] = []
    for j in range(n_min):
        acc = sum(stake_norm_e9[i] * w_norm_u16[i][j] for i in range(n_val))
        raw_rank_e9.append(acc // U16_MAX)

    owner_cut_rao = (tempo_emission_rao * OWNER_CUT_BPS) // BPS_DENOMINATOR
    validator_pool_rao = (tempo_emission_rao * VALIDATOR_DIVIDENDS_BPS) // BPS_DENOMINATOR
    miner_pool_rao = tempo_emission_rao - owner_cut_rao - validator_pool_rao

    miner_incentives_rao = _apportion_exact_rao(miner_pool_rao, raw_rank_e9)
    validator_dividends_rao = _apportion_exact_rao(validator_pool_rao, validator_stakes_rao)
    return {
        "miner_incentives_rao": miner_incentives_rao,
        "owner_cut_rao": owner_cut_rao,
        "validator_dividends_rao": validator_dividends_rao,
    }

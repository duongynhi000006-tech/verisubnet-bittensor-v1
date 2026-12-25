#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2 -- Commit-Reveal Weights v3 (CRv3) & Fixed-Point Subtensor Yuma Consensus.

Implements:
  - Commit-Reveal Weights v3 (CRv3): SHA-256 domain-separated weight commitments in Tempo T
    with strict reveal enforcement in [T+1, T+2], eliminating free-riding weight copiers.
  - Stake-weighted kappa (0.50) consensus weight-clipping: suppresses minority validator-miner
    cartels (< 50% stake) down to 0.000000 TAO emission drain.
  - Liquid Alpha (0.70..0.90) consensus-adaptive EMA bonds.
  - Hamilton Largest-Remainder exact 0-rao emission apportionment (18% Owner / 41% Validators
    / 41% Miners = 100.00% conservation with 0-rao rounding drift).
"""

import sys

sys.dont_write_bytecode = True

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

RAO_PER_TAO = 1_000_000_000
FIXED_SCALE = 1_000_000_000
U16_MAX = 65_535
BPS_DENOMINATOR = 10_000

OWNER_CUT_BPS = 1_800
VALIDATOR_DIVIDENDS_BPS = 4_100
MINER_INCENTIVES_BPS = 4_100

KAPPA_U16 = 32_768  # 0.50 stake-weighted quantile floor
LIQUID_ALPHA_LOW_BPS = 7_000
LIQUID_ALPHA_HIGH_BPS = 9_000
MIN_VALIDATOR_PERMIT_RAO = 1_000 * RAO_PER_TAO


def verify_validator_stake_permit(stake_rao: int) -> None:
    if not isinstance(stake_rao, int) or isinstance(stake_rao, bool):
        raise ValueError("Validator stake must be an integer rao amount")
    if stake_rao < MIN_VALIDATOR_PERMIT_RAO:
        raise ValueError(
            f"Validator stake {stake_rao} rao below permit floor {MIN_VALIDATOR_PERMIT_RAO}"
        )


def verify_tempo_rao_emission_conservation(
    owner_cut_rao: int,
    validator_dividends_rao: Sequence[int],
    miner_incentives_rao: Sequence[int],
    tempo_emission_rao: int,
) -> None:
    total = owner_cut_rao + sum(validator_dividends_rao) + sum(miner_incentives_rao)
    if total != tempo_emission_rao:
        raise ValueError(
            f"Rao conservation violation: distributed {total} != expected {tempo_emission_rao}"
        )


def compute_crv3_commit_hash(
    netuid: int,
    tempo: int,
    validator_hotkey: str,
    uids: Sequence[int],
    weights_u16: Sequence[int],
    reveal_salt: str,
) -> str:
    """Computes domain-separated Commit-Reveal Weights v3 SHA-256 commitment digest."""
    if len(uids) != len(weights_u16) or len(uids) == 0:
        raise ValueError("uids and weights_u16 must be non-empty and equal length")
    for w in weights_u16:
        if not isinstance(w, int) or isinstance(w, bool) or not (0 <= w <= U16_MAX):
            raise ValueError(f"Weight out of u16 range: {w!r}")
    pairs = ",".join(f"{int(u)}:{int(w)}" for u, w in zip(uids, weights_u16))
    payload = (
        f"VERISUBNET_V2_CRV3|{int(netuid)}|{int(tempo)}|{validator_hotkey}|"
        f"{pairs}|{reveal_salt}"
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class WeightCommitmentRecord:
    netuid: int
    commit_tempo: int
    validator_hotkey: str
    commit_hash: str
    reveal_min_tempo: int
    reveal_max_tempo: int


class CRv3WeightLedger:
    """Enforces Commit-Reveal Weights v3 window rules [T+1, T+2] before weight acceptance."""

    def __init__(self, netuid: int) -> None:
        self.netuid = int(netuid)
        self._commits: Dict[Tuple[int, str], WeightCommitmentRecord] = {}
        self._revealed: Dict[Tuple[int, str], Tuple[List[int], List[int]]] = {}

    def commit_weights(
        self,
        tempo: int,
        validator_hotkey: str,
        commit_hash: str,
    ) -> WeightCommitmentRecord:
        if len(commit_hash) != 64:
            raise ValueError("Invalid CRv3 commit_hash length")
        rec = WeightCommitmentRecord(
            netuid=self.netuid,
            commit_tempo=int(tempo),
            validator_hotkey=validator_hotkey,
            commit_hash=commit_hash,
            reveal_min_tempo=int(tempo) + 1,
            reveal_max_tempo=int(tempo) + 2,
        )
        self._commits[(int(tempo), validator_hotkey)] = rec
        return rec

    def reveal_weights(
        self,
        commit_tempo: int,
        current_tempo: int,
        validator_hotkey: str,
        uids: Sequence[int],
        weights_u16: Sequence[int],
        reveal_salt: str,
    ) -> Tuple[bool, str]:
        key = (int(commit_tempo), validator_hotkey)
        rec = self._commits.get(key)
        if rec is None:
            return False, "CRV3_NO_PRIOR_COMMIT"
        if int(current_tempo) < rec.reveal_min_tempo:
            return False, "CRV3_REVEAL_TOO_EARLY"
        if int(current_tempo) > rec.reveal_max_tempo:
            return False, "CRV3_REVEAL_WINDOW_EXPIRED"
        recomputed = compute_crv3_commit_hash(
            self.netuid, commit_tempo, validator_hotkey, uids, weights_u16, reveal_salt
        )
        if not hmac.compare_digest(recomputed, rec.commit_hash):
            return False, "CRV3_HASH_MISMATCH"
        self._revealed[key] = (list(uids), [int(w) for w in weights_u16])
        return True, "CRV3_REVEAL_VERIFIED"

    def get_revealed_weights(
        self, commit_tempo: int, validator_hotkey: str
    ) -> Optional[Tuple[List[int], List[int]]]:
        return self._revealed.get((int(commit_tempo), validator_hotkey))


def apportion_exact_rao(pool_rao: int, numerators: Sequence[int]) -> List[int]:
    """Hamilton / Largest-Remainder integer apportionment with 0-rao rounding drift."""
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
    """Computes Subtensor Yuma stake-weighted (1 - kappa) consensus floor W_bar_j."""
    total_stake = sum(validator_stakes_rao)
    if total_stake <= 0:
        return 0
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


def scores_to_u16_weights(scores: Sequence[float]) -> List[int]:
    """Converts non-negative floating-point miner scores to normalized u16 Subtensor weights."""
    clean = [max(0.0, float(s)) for s in scores]
    total = sum(clean)
    if total <= 0.0:
        return [0] * len(clean)
    return [min(U16_MAX, int(round((s / total) * U16_MAX))) for s in clean]


def run_yuma_consensus_tempo(
    validator_stakes_rao: Sequence[int],
    weight_matrix_u16: Sequence[Sequence[int]],
    prev_bonds_e9: Optional[Sequence[Sequence[int]]],
    tempo_emission_rao: int,
    kappa_u16: int = KAPPA_U16,
    liquid_alpha_enabled: bool = True,
) -> Dict[str, Any]:
    """Executes one full Subtensor Yuma Consensus tempo with exact 0-rao conservation."""
    n_val = len(validator_stakes_rao)
    if n_val == 0 or len(weight_matrix_u16) != n_val:
        raise ValueError("Invalid validator dimensions in Yuma Consensus")
    n_min = len(weight_matrix_u16[0])
    if n_min == 0:
        raise ValueError("Invalid miner dimension in Yuma Consensus")

    for st in validator_stakes_rao:
        verify_validator_stake_permit(st)

    total_stake_rao = sum(validator_stakes_rao)
    stake_norm_e9 = [(st * FIXED_SCALE) // total_stake_rao for st in validator_stakes_rao]

    w_norm_u16: List[List[int]] = []
    for row in weight_matrix_u16:
        if len(row) != n_min:
            raise ValueError("Ragged weight matrix row in Yuma Consensus")
        r_sum = sum(row)
        if r_sum <= 0:
            w_norm_u16.append([0] * n_min)
        else:
            w_norm_u16.append([(int(v) * U16_MAX) // r_sum for v in row])

    w_bar_u16: List[int] = []
    for j in range(n_min):
        col = [w_norm_u16[i][j] for i in range(n_val)]
        w_bar_u16.append(
            compute_stake_weighted_kappa_clip_threshold(validator_stakes_rao, col, kappa_u16)
        )

    w_clipped_u16: List[List[int]] = [
        [min(w_norm_u16[i][j], w_bar_u16[j]) for j in range(n_min)] for i in range(n_val)
    ]

    validator_trust_e9: List[int] = []
    clipped_cells_count = 0
    for i in range(n_val):
        raw_row_sum = sum(w_norm_u16[i])
        clip_row_sum = sum(w_clipped_u16[i])
        for j in range(n_min):
            if w_clipped_u16[i][j] < w_norm_u16[i][j]:
                clipped_cells_count += 1
        validator_trust_e9.append(
            (clip_row_sum * FIXED_SCALE) // raw_row_sum if raw_row_sum > 0 else 0
        )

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

    max_c = max(clipped_incentive_num_e9) if any(clipped_incentive_num_e9) else 1
    bonds_e9: List[List[int]] = [[0] * n_min for _ in range(n_val)]
    for j in range(n_min):
        col_denom = sum(stake_norm_e9[i] * w_clipped_u16[i][j] for i in range(n_val))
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

    owner_cut_rao = (tempo_emission_rao * OWNER_CUT_BPS) // BPS_DENOMINATOR
    validator_pool_rao = (tempo_emission_rao * VALIDATOR_DIVIDENDS_BPS) // BPS_DENOMINATOR
    miner_pool_rao = tempo_emission_rao - owner_cut_rao - validator_pool_rao
    if MINER_INCENTIVES_BPS != 4_100:
        raise ValueError("Unexpected MINER_INCENTIVES_BPS constant")

    validator_dividends_rao = apportion_exact_rao(validator_pool_rao, dividend_num_e9)
    miner_incentives_rao = apportion_exact_rao(miner_pool_rao, clipped_incentive_num_e9)

    verify_tempo_rao_emission_conservation(
        owner_cut_rao,
        validator_dividends_rao,
        miner_incentives_rao,
        tempo_emission_rao,
    )

    return {
        "w_bar_u16": w_bar_u16,
        "w_clipped_u16": w_clipped_u16,
        "clipped_cells_count": clipped_cells_count,
        "validator_trust_e9": validator_trust_e9,
        "miner_trust_e9": miner_trust_e9,
        "pre_clip_rank_e9": pre_clip_rank_e9,
        "clipped_incentive_num_e9": clipped_incentive_num_e9,
        "bonds_e9": bonds_e9,
        "owner_cut_rao": owner_cut_rao,
        "validator_dividends_rao": validator_dividends_rao,
        "miner_incentives_rao": miner_incentives_rao,
        "total_distributed_rao": owner_cut_rao
        + sum(validator_dividends_rao)
        + sum(miner_incentives_rao),
        "rao_drift": 0,
    }

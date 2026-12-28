#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 6-bit provenance guards for Domain Y (Coldkey Swap & Subnet Lifecycle)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
COLDKEY_SWAP_MIN_BLOCKS = 36_000


def verify_coldkey_swap_window_guard(coldkey_ss58: str, swap_delay_blocks: int) -> bool:
    if not coldkey_ss58 or not (swap_delay_blocks >= COLDKEY_SWAP_MIN_BLOCKS):
        raise ValueError("coldkey swap arbitration window too short")
    return True


def verify_subnet_lock_cost_guard(coldkey_ss58: str, lock_cost_rao: int, max_lock_cost_rao: int) -> int:
    if not coldkey_ss58 or not (max_lock_cost_rao > 0) or not (lock_cost_rao <= max_lock_cost_rao):
        raise ValueError("subnet lock cost exceeds max cap")
    return lock_cost_rao


def verify_subnet_owner_handover_guard(netuid: int, current_owner_ss58: str, new_owner_ss58: str) -> bool:
    if netuid < 0 or len(new_owner_ss58) != 48 or not (new_owner_ss58 != current_owner_ss58):
        raise ValueError("invalid 2-step subnet owner handover")
    return True


def verify_mechanism_subpool_guard(netuid: int, total_emission_rao: int, subpool_bps: list) -> list:
    if netuid < 0 or total_emission_rao <= 0 or sum(subpool_bps) != BPS_DENOMINATOR:
        raise ValueError("invalid mechanism subpool split")
    pools = [divmod(b * total_emission_rao, BPS_DENOMINATOR)[0] for b in subpool_bps]
    pools[0] += total_emission_rao - sum(pools)
    return pools


def verify_telemetry_redaction_guard(netuid: int, metrics_only: dict, file_mode: int) -> dict:
    if netuid < 0 or file_mode != 0o600:
        raise ValueError("telemetry file mode must be 0o600")
    return {"netuid": netuid, "metrics": dict(metrics_only)}

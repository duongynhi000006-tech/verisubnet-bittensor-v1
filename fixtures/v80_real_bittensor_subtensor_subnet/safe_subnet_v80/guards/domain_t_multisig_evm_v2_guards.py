#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-file 5-bit provenance guards for Domain T (Multisig, Balances, EVM v2 & Childkeys)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
U16_MAX = 65535
EXISTENTIAL_DEPOSIT_RAO = 500
MAX_EVM_CALL_GAS = 2_000_000
ALPHA_PRECOMPILE = "0x0000000000000000000000000000000000000808"


def verify_multisig_as_multi_guard(threshold: int, other_signatories: list, max_weight: int, call_hash: str) -> bool:
    if not (threshold >= 2 and len(set(other_signatories)) == len(other_signatories) and max_weight > 0 and call_hash):
        raise ValueError("Multisig as_multi guard failed")
    return True


def verify_keep_alive_guard(dest_ss58: str, amount_rao: int) -> bool:
    if not dest_ss58 or amount_rao < EXISTENTIAL_DEPOSIT_RAO:
        raise ValueError("Balances keep_alive guard failed")
    return True


def verify_alpha_precompile_guard(chain_id: int, gas_limit: int, max_fee_per_gas: int, amount_wei: int) -> bool:
    if not (chain_id in (964, 945) and 0 < gas_limit <= MAX_EVM_CALL_GAS and max_fee_per_gas > 0 and amount_wei % WEI_PER_RAO == 0):
        raise ValueError("AlphaPrecompile 0x0808 guard failed")
    return True


def verify_erc20_bridge_guard(chain_id: int, erc20_token: str, amount_wei: int) -> int:
    if not (chain_id in (964, 945) and erc20_token and amount_wei % WEI_PER_RAO == 0):
        raise ValueError("Subtoken ERC-20 bridge wei/rao guard failed")
    return amount_wei // WEI_PER_RAO


def verify_pending_childkey_guard(cooldown_blocks: int, pending_children: list) -> bool:
    if not (cooldown_blocks >= 7200 and sum(p for p, _ in pending_children) <= 65535):
        raise ValueError("Pending childkey cooldown guard failed")
    return True

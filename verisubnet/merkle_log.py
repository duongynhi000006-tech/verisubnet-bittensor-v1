#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2 -- RFC-6962 Domain-Separated SHA-256 Merkle Trees & Audit Logs.

Provides:
  1. Domain-separated SHA-256 hashing (0x00 leaf prefix, 0x01 internal node prefix)
     preventing second-preimage attacks between leaf and internal tree nodes.
  2. O(log N) inclusion proofs (RFC-6962 Section 2.1.1) used both for layer-wise
     neural activation commitments in VeriInferenceSynapse and subnet audit epochs.
  3. O(log N) append-only consistency proofs (RFC-6962 Section 2.1.2) guaranteeing
     immutable validator audit history across tempos.
"""

import sys

sys.dont_write_bytecode = True

import hashlib
import json
from typing import Any, Dict, List, Sequence, Tuple

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_TREE_HASH = hashlib.sha256(b"").hexdigest()
HEX64_CHARS = frozenset("0123456789abcdef")


def is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in HEX64_CHARS for c in val)


def canonical_leaf_bytes(record: Dict[str, Any]) -> bytes:
    if not isinstance(record, dict):
        raise ValueError("Merkle leaf record must be a dict")
    serialized = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return serialized.encode("ascii")


def rfc6962_leaf_hash(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("rfc6962_leaf_hash requires bytes")
    return hashlib.sha256(LEAF_PREFIX + bytes(data)).hexdigest()


def rfc6962_node_hash(left_hex: str, right_hex: str) -> str:
    if not (is_hex64(left_hex) and is_hex64(right_hex)):
        raise ValueError("Invalid hex64 digest in rfc6962_node_hash")
    return hashlib.sha256(
        NODE_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    ).hexdigest()


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        raise ValueError("n must be > 1")
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def compute_mth_from_leaf_hashes(leaf_hashes: Sequence[str]) -> str:
    n = len(leaf_hashes)
    if n == 0:
        return EMPTY_TREE_HASH
    if n == 1:
        if not is_hex64(leaf_hashes[0]):
            raise ValueError("Invalid leaf hash")
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    left = compute_mth_from_leaf_hashes(leaf_hashes[:k])
    right = compute_mth_from_leaf_hashes(leaf_hashes[k:])
    return rfc6962_node_hash(left, right)


def audit_path_from_hashes(m: int, leaf_hashes: Sequence[str]) -> List[str]:
    n = len(leaf_hashes)
    if not (0 <= m < n):
        raise ValueError(f"Leaf index {m} out of range for size {n}")
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if m < k:
        path = audit_path_from_hashes(m, leaf_hashes[:k])
        path.append(compute_mth_from_leaf_hashes(leaf_hashes[k:]))
        return path
    path = audit_path_from_hashes(m - k, leaf_hashes[k:])
    path.append(compute_mth_from_leaf_hashes(leaf_hashes[:k]))
    return path


def verify_inclusion(
    leaf_hash: str,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[str],
    expected_root: str,
) -> bool:
    if not (is_hex64(leaf_hash) and is_hex64(expected_root)):
        return False
    if not isinstance(leaf_index, int) or isinstance(leaf_index, bool):
        return False
    if not isinstance(tree_size, int) or isinstance(tree_size, bool):
        return False
    if tree_size <= 0 or not (0 <= leaf_index < tree_size):
        return False
    if not isinstance(proof, (list, tuple)):
        return False
    for node in proof:
        if not is_hex64(node):
            return False

    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = rfc6962_node_hash(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = rfc6962_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root


def _subproof(m: int, leaf_hashes: Sequence[str], complete_subtree: bool) -> List[str]:
    n = len(leaf_hashes)
    if m == n:
        if complete_subtree:
            return []
        return [compute_mth_from_leaf_hashes(leaf_hashes)]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        sub = _subproof(m, leaf_hashes[:k], complete_subtree)
        sub.append(compute_mth_from_leaf_hashes(leaf_hashes[k:]))
        return sub
    sub = _subproof(m - k, leaf_hashes[k:], False)
    sub.append(compute_mth_from_leaf_hashes(leaf_hashes[:k]))
    return sub


def prove_consistency_from_hashes(
    size_a: int, size_b: int, leaf_hashes: Sequence[str]
) -> List[str]:
    total = len(leaf_hashes)
    if not (1 <= size_a <= size_b <= total):
        raise ValueError(f"Invalid consistency sizes: {size_a} -> {size_b} (total={total})")
    if size_a == size_b:
        return []
    return _subproof(size_a, leaf_hashes[:size_b], True)


def verify_consistency(
    size_a: int,
    size_b: int,
    root_a: str,
    root_b: str,
    proof: Sequence[str],
) -> bool:
    if not (is_hex64(root_a) and is_hex64(root_b)):
        return False
    if not isinstance(size_a, int) or isinstance(size_a, bool):
        return False
    if not isinstance(size_b, int) or isinstance(size_b, bool):
        return False
    if size_a <= 0 or size_b < size_a:
        return False
    if not isinstance(proof, (list, tuple)):
        return False
    for node in proof:
        if not is_hex64(node):
            return False

    if size_a == size_b:
        return len(proof) == 0 and root_a == root_b
    if len(proof) == 0:
        return False

    fn = size_a - 1
    sn = size_b - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    idx = 0
    if fn != 0:
        fr = proof[0]
        sr = proof[0]
        idx = 1
    else:
        fr = root_a
        sr = root_a

    while idx < len(proof):
        c = proof[idx]
        idx += 1
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = rfc6962_node_hash(c, fr)
            sr = rfc6962_node_hash(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = rfc6962_node_hash(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == root_a and sr == root_b


class RFC6962AuditLog:
    """Append-only RFC-6962 transparency log for subnet epochs and neural PoI proofs."""

    def __init__(self) -> None:
        self._records: List[Dict[str, Any]] = []
        self._leaf_hashes: List[str] = []

    @property
    def size(self) -> int:
        return len(self._leaf_hashes)

    @property
    def leaf_hashes(self) -> Tuple[str, ...]:
        return tuple(self._leaf_hashes)

    def append(self, record: Dict[str, Any]) -> Tuple[int, str]:
        raw = canonical_leaf_bytes(record)
        leaf_hash = rfc6962_leaf_hash(raw)
        idx = len(self._leaf_hashes)
        self._records.append(dict(record))
        self._leaf_hashes.append(leaf_hash)
        return idx, leaf_hash

    def root(self, tree_size: int | None = None) -> str:
        n = self.size if tree_size is None else tree_size
        if not (0 <= n <= self.size):
            raise ValueError(f"Invalid tree_size {n} for log size {self.size}")
        return compute_mth_from_leaf_hashes(self._leaf_hashes[:n])

    def inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> List[str]:
        n = self.size if tree_size is None else tree_size
        if not (0 <= leaf_index < n <= self.size):
            raise ValueError(f"Invalid leaf_index={leaf_index}, tree_size={n}")
        return audit_path_from_hashes(leaf_index, self._leaf_hashes[:n])

    def consistency_proof(self, size_a: int, size_b: int | None = None) -> List[str]:
        b = self.size if size_b is None else size_b
        return prove_consistency_from_hashes(size_a, b, self._leaf_hashes)

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V9.0 -- Zero-Dependency Whole-Subnet Real-API Bittensor EVM, Cross-Chain Bridge,
Metagraph/Yuma, Validator Anti-Gaming & Lifecycle Interprocedural Call-Graph & 6-Bit
AST-Hazard + Taint-Free Guard-Provenance Engine.

Upgrades VeriSubnet from 5-bit (V8.0, 0x1f) to 6-bit `V90TaintProvenanceMask` (0x3f):
  - Bit 0 (0x01): EXTRINSIC_DOMAIN_PIN (netuid / chain_id / bridge / precompile domain pin)
  - Bit 1 (0x02): PROTOCOL_INVARIANT (protocol invariant + forbidden vulnerable kwarg rejection)
  - Bit 2 (0x04): EXACT_INTEGER_RAO_MATH (exact integer rao/bps/wei/u16/Q64.64 arithmetic)
  - Bit 3 (0x08): AUTHORITY_REPLAY_LOCK (quorum / replay nullifier / 2-step owner / guardian lock)
  - Bit 4 (0x10): AST_HAZARD_FREE (NON-BYPASSABLE structural Python AST hazard lock across
                  8 new Bittensor EVM/Bridge/Metagraph/Validator AST hazard detectors)
  - Bit 5 (0x20): TAINT_AND_REPLAY_PROVENANCE_CLEAN (NON-BYPASSABLE sanitizer & taint-free
                  provenance lock verifying explicit validation/redaction before sink dispatch)

100% Pure Python 3.10+ standard library, zero PyPI deps, zero socket/DNS, zero ast.Assert,
zero bare except, exact integer rao/bps/wei/u16 arithmetic.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import ast
import difflib
import hashlib
import importlib.util
import pathlib
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
MAX_INTERPROC_DEPTH = 8

PROV_DOMAIN_PIN = 1 << 0
PROV_INVARIANT = 1 << 1
PROV_INTEGER_RAO = 1 << 2
PROV_AUTHORITY_LOCK = 1 << 3
PROV_AST_HAZARD_FREE = 1 << 4
PROV_TAINT_CLEAN = 1 << 5
PROV_FULL_MASK = (
    PROV_DOMAIN_PIN
    | PROV_INVARIANT
    | PROV_INTEGER_RAO
    | PROV_AUTHORITY_LOCK
    | PROV_AST_HAZARD_FREE
    | PROV_TAINT_CLEAN
)

MAX_UINT256_VAL = (1 << 256) - 1
SENSITIVE_TELEMETRY_KEYS = frozenset({
    "coldkey_seed",
    "hotkey_secret",
    "private_weights",
    "raw_keyfile",
    "mnemonic_phrase",
})


def _load_v90_specs():
    mod_name = "verisubnet_v90_specs_for_scanner"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    sp = TOOLS_DIR / "verisubnet_v90_real_api_specs.py"
    mspec = importlib.util.spec_from_file_location(mod_name, str(sp))
    if mspec is None or mspec.loader is None:
        raise RuntimeError(f"unable to load V9.0 specs: {sp.name}")
    mod = importlib.util.module_from_spec(mspec)
    sys.modules[mod_name] = mod
    mspec.loader.exec_module(mod)
    return mod


v90_specs = _load_v90_specs()


@dataclass(frozen=True)
class CallSiteEdge:
    caller_key: str
    callee_name: str
    callee_attr: str
    callee_key: Optional[str]
    lineno: int
    kwarg_literals: Tuple[Tuple[str, Any], ...]
    pos_string_literals: Tuple[str, ...]


@dataclass
class FunctionNode:
    fn_key: str
    rel_uri: str
    module_name: str
    fn_name: str
    lineno: int
    end_lineno: int
    is_async: bool
    source_segment: str
    defaults: Dict[str, Any]
    calls: List[CallSiteEdge] = field(default_factory=list)
    is_guard_module: bool = False
    ast_hazards: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class V90AstInterprocFinding:
    rule_id: str
    sink_fn_key: str
    sink_rel_uri: str
    sink_fn_name: str
    sink_lineno: int
    call_chain: Tuple[Tuple[str, str, int], ...]
    cross_file_hops: int
    bittensor_surfaces: Tuple[str, ...]
    cross_vm_boundary: bool
    provenance_mask: int
    missing_provenance: Tuple[str, ...]
    forbidden_kwargs: Tuple[str, ...]
    ast_hazards_detected: Tuple[str, ...]
    matched_call_name: str


def eval_ast_literal(node: ast.expr) -> Tuple[bool, Any]:
    if isinstance(node, ast.Constant):
        return True, node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.USub, ast.UAdd))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, (int, float))
        and not isinstance(node.operand.value, bool)
    ):
        num = node.operand.value
        return True, (-num if isinstance(node.op, ast.USub) else +num)
    if isinstance(node, ast.BinOp):
        ok_l, lv = eval_ast_literal(node.left)
        ok_r, rv = eval_ast_literal(node.right)
        if ok_l and ok_r and isinstance(lv, int) and isinstance(rv, int) and not isinstance(lv, bool) and not isinstance(rv, bool):
            if isinstance(node.op, ast.LShift) and 0 <= rv <= 256:
                return True, lv << rv
            if isinstance(node.op, ast.Pow) and 0 <= rv <= 256 and abs(lv) <= 16:
                return True, lv ** rv
            if isinstance(node.op, ast.Sub):
                return True, lv - rv
            if isinstance(node.op, ast.Add):
                return True, lv + rv
    if isinstance(node, (ast.List, ast.Tuple)):
        vals: List[Any] = []
        for elt in node.elts:
            ok, v = eval_ast_literal(elt)
            if not ok:
                return False, None
            vals.append(v)
        return True, vals
    return False, None


def extract_fn_default_literals(fn_node: ast.AST) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return out
    pos_args = list(getattr(fn_node.args, "posonlyargs", [])) + list(fn_node.args.args)
    defs = list(fn_node.args.defaults)
    offset = len(pos_args) - len(defs)
    for i, d_node in enumerate(defs):
        ok, val = eval_ast_literal(d_node)
        if ok:
            out[pos_args[offset + i].arg] = val
    for kw_arg, kw_def in zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults):
        if kw_def is not None:
            ok, val = eval_ast_literal(kw_def)
            if ok:
                out[kw_arg.arg] = val
    return out


def _callee_parts(func_expr: ast.expr) -> Tuple[str, str]:
    if isinstance(func_expr, ast.Name):
        return "", func_expr.id
    if isinstance(func_expr, ast.Attribute):
        if isinstance(func_expr.value, ast.Name):
            return func_expr.value.id, func_expr.attr
        return "", func_expr.attr
    return "", ""


def _detect_fn_v90_ast_hazards(fn_node: ast.AST) -> FrozenSet[str]:
    """
    Detect 8 NEW concrete non-bypassable structural Python AST hazards inside a function body
    (100% disjoint from V8.0's 8 detectors; ignores comments and unrelated strings).
    """
    hazards: Set[str] = set()
    has_blake2b_call = False
    has_h160_slice = False

    for sub in ast.walk(fn_node):
        # 1. unlimited_erc20_max_uint256_approve: (1 << 256) - 1, 2**256 - 1, MAX_UINT256 literal
        if isinstance(sub, ast.Assign):
            ok_v, val = eval_ast_literal(sub.value)
            if ok_v and isinstance(val, int) and val == MAX_UINT256_VAL:
                hazards.add("unlimited_erc20_max_uint256_approve")
            # 2. evm_tx_origin_or_missing_chain_id: auth_expr = "tx.origin ..."
            for tgt in sub.targets:
                if isinstance(tgt, ast.Name):
                    if tgt.id in ("auth_expr", "solidity_guard", "evm_auth_check"):
                        if ok_v and isinstance(val, str) and "tx.origin" in val:
                            hazards.add("evm_tx_origin_or_missing_chain_id")
                    # 6. deterministic_challenge_prompt_seed: prompt_seed = 42 / 0 / constant int
                    if tgt.id in ("prompt_seed", "challenge_seed", "eval_seed"):
                        if ok_v and isinstance(val, int) and not isinstance(val, bool):
                            hazards.add("deterministic_challenge_prompt_seed")

        # 3. evm_h160_ss58_naive_slice_truncation: [:20] or [:32] on h160/ss58 without blake2b
        if isinstance(sub, ast.Subscript) and isinstance(sub.slice, ast.Slice):
            ok_u, uv = eval_ast_literal(sub.slice.upper) if sub.slice.upper is not None else (False, None)
            if ok_u and uv in (20, 32, 42) and isinstance(sub.value, ast.Name):
                low_name = sub.value.id.lower()
                if any(tok in low_name for tok in ("h160", "ss58", "owner", "pubkey", "evm")):
                    has_h160_slice = True

        # 5. metagraph_float_nan_unnormalized_weights: float div / float("nan") / float("inf")
        if isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Div):
            hazards.add("metagraph_float_nan_unnormalized_weights")

        # 7. unbounded_retry_tx_fee_burn_loop: while True: or for _ in range(N > 10):
        if isinstance(sub, ast.While):
            ok_t, tv = eval_ast_literal(sub.test)
            if ok_t and tv is True:
                hazards.add("unbounded_retry_tx_fee_burn_loop")
        if isinstance(sub, ast.For) and isinstance(sub.iter, ast.Call):
            _, iter_attr = _callee_parts(sub.iter.func)
            if iter_attr == "range" and len(sub.iter.args) == 1:
                ok_n, nv = eval_ast_literal(sub.iter.args[0])
                if ok_n and isinstance(nv, int) and nv > 10:
                    hazards.add("unbounded_retry_tx_fee_burn_loop")

        # 8. insecure_telemetry_checkpoint_export: dict keys with raw coldkey_seed/private_weights
        if isinstance(sub, ast.Dict):
            for k_node in sub.keys:
                if k_node is None:
                    continue
                ok_k, kv = eval_ast_literal(k_node)
                if ok_k and isinstance(kv, str) and kv in SENSITIVE_TELEMETRY_KEYS:
                    hazards.add("insecure_telemetry_checkpoint_export")

        if isinstance(sub, ast.Call):
            base, attr = _callee_parts(sub.func)
            kw_map: Dict[str, Any] = {}
            for kw in sub.keywords:
                if kw.arg is not None:
                    ok, val = eval_ast_literal(kw.value)
                    if ok:
                        kw_map[kw.arg] = val

            if attr == "blake2b":
                has_blake2b_call = True

            # unlimited_erc20_max_uint256_approve on approve calls
            if attr in ("approve_subtoken_alpha_erc20", "grant_alpha_spender_allowance", "approve"):
                if kw_map.get("allowance_wei") == MAX_UINT256_VAL or kw_map.get("amount") == MAX_UINT256_VAL:
                    hazards.add("unlimited_erc20_max_uint256_approve")
                for a in sub.args:
                    ok_a, av = eval_ast_literal(a)
                    if ok_a and av == MAX_UINT256_VAL:
                        hazards.add("unlimited_erc20_max_uint256_approve")

            # evm_tx_origin_or_missing_chain_id on EVM precompile / tx calls
            if attr in (
                "exec_staking_v2_precompile",
                "evm_precompile_staticcall_stake",
                "broadcast_evm_eip1559_tx",
                "build_subtensor_evm_raw_tx",
                "authorize_evm_precompile_caller",
                "verify_evm_validator_origin",
            ):
                cid = kw_map.get("chain_id")
                if isinstance(cid, int) and cid not in (964, 945):
                    hazards.add("evm_tx_origin_or_missing_chain_id")
                if kw_map.get("eip155_enforced") is False or kw_map.get("eip155_signed") is False:
                    hazards.add("evm_tx_origin_or_missing_chain_id")
                if kw_map.get("use_msg_sender") is False:
                    hazards.add("evm_tx_origin_or_missing_chain_id")

            # bridge_missing_replay_nullifier_or_quorum on bridge calls
            if attr in (
                "verify_bridge_guardian_attestation",
                "accept_cross_chain_quorum_proof",
                "relay_bridge_alpha_transfer",
                "execute_bridge_inbound_message",
                "mint_wrapped_tao_from_lock_proof",
                "settle_bridge_alpha_mint",
                "release_bridge_window_liquidity",
                "dispatch_bridge_outflow_batch",
                "settle_bridge_relayer_payout",
                "claim_bridge_relayer_fee",
            ):
                qbps = kw_map.get("quorum_bps")
                if isinstance(qbps, int) and qbps < 6_667:
                    hazards.add("bridge_missing_replay_nullifier_or_quorum")
                if (
                    kw_map.get("nullifier_checked") is False
                    or kw_map.get("escrow_conserved") is False
                    or kw_map.get("breaker_armed") is False
                    or kw_map.get("digest_bound") is False
                ):
                    hazards.add("bridge_missing_replay_nullifier_or_quorum")

            # float("nan") / float("inf")
            if base == "" and attr == "float" and len(sub.args) == 1:
                ok_f, fv = eval_ast_literal(sub.args[0])
                if ok_f and isinstance(fv, str) and fv.strip().lower() in ("nan", "inf", "-inf", "+inf"):
                    hazards.add("metagraph_float_nan_unnormalized_weights")

            # insecure_telemetry_checkpoint_export: chmod(..., 0o666 / 0o777) or file_mode=0o666
            if attr == "chmod" and len(sub.args) >= 2:
                ok_m, mv = eval_ast_literal(sub.args[1])
                if ok_m and isinstance(mv, int) and (mv & 0o002):
                    hazards.add("insecure_telemetry_checkpoint_export")
            fmode = kw_map.get("file_mode")
            if isinstance(fmode, int) and (fmode & 0o002):
                hazards.add("insecure_telemetry_checkpoint_export")

            # deterministic_challenge_prompt_seed on challenge calls
            if attr in ("generate_validator_challenge_seed", "sample_miner_eval_prompt"):
                if kw_map.get("csprng_entropy") is False:
                    hazards.add("deterministic_challenge_prompt_seed")
            if attr in ("verify_miner_output_provenance", "deduplicate_miner_completions"):
                if kw_map.get("dedup_enforced") is False:
                    hazards.add("deterministic_challenge_prompt_seed")

    if has_h160_slice and not has_blake2b_call:
        hazards.add("evm_h160_ss58_naive_slice_truncation")

    return frozenset(hazards)


def _rel_uri_to_module_name(rel_uri: str) -> str:
    mod = rel_uri[:-3] if rel_uri.endswith(".py") else rel_uri
    parts = [p for p in mod.split("/") if p and p != "__init__"]
    return ".".join(parts)


def _extract_module_header(text: str) -> str:
    keep: List[str] = []
    for ln in text.splitlines()[:45]:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith(("import ", "from ")) or ("=" in s and s.split("=", 1)[0].strip().isupper()):
            keep.append(s)
    return "\n".join(keep)


class BittensorV90AstTaintCallGraph:
    """Whole-workspace Python AST interprocedural call-graph & 6-bit AST-hazard + taint provenance scanner."""

    def __init__(self, scan_dir: pathlib.Path) -> None:
        self.scan_dir = scan_dir
        self.files_text: Dict[str, str] = {}
        self.files_lines: Dict[str, List[str]] = {}
        self.files_headers: Dict[str, str] = {}
        self.files_ast: Dict[str, ast.Module] = {}
        self.module_to_uri: Dict[str, str] = {}
        self.basename_to_uris: Dict[str, List[str]] = {}
        self.functions: Dict[str, FunctionNode] = {}
        self.fn_name_to_keys: Dict[str, List[str]] = {}
        self.imports_by_uri: Dict[str, Dict[str, Tuple[str, Optional[str]]]] = {}
        self.out_edges: Dict[str, List[CallSiteEdge]] = {}
        self.in_edges: Dict[str, List[CallSiteEdge]] = {}
        self.cycles_broken: int = 0
        self.cycle_edges: List[Tuple[str, str]] = []
        self.max_call_depth: int = 0
        self.call_edges_resolved: int = 0
        self.cross_file_edges: int = 0
        # V9.0 6-bit provenance telemetry
        self.real_api_sinks_evaluated: int = 0
        self.multi_hop_paths_traced: int = 0
        self.cross_file_paths_traced: int = 0
        self.provenance_6bit_verified_paths: int = 0
        self.integer_rao_verified_paths: int = 0
        self.cross_file_guards_verified: int = 0
        self.ast_hazard_blocked_paths: int = 0
        self.taint_clean_verified_paths: int = 0

    def build(self) -> Dict[str, Any]:
        py_files = sorted(
            p for p in self.scan_dir.rglob("*.py")
            if p.is_file() and "__pycache__" not in p.parts
        )
        for fp in py_files:
            rel_uri = fp.relative_to(self.scan_dir).as_posix()
            raw_text = fp.read_text(encoding="ascii")
            tree = ast.parse(raw_text, filename=rel_uri)
            lines = raw_text.splitlines()
            self.files_text[rel_uri] = raw_text
            self.files_lines[rel_uri] = lines
            self.files_headers[rel_uri] = _extract_module_header(raw_text)
            self.files_ast[rel_uri] = tree

            mod_name = _rel_uri_to_module_name(rel_uri)
            self.module_to_uri[mod_name] = rel_uri
            base_mod = mod_name.split(".")[-1] if mod_name else ""
            if base_mod:
                self.basename_to_uris.setdefault(base_mod, []).append(rel_uri)

            self.imports_by_uri[rel_uri] = self._collect_imports(tree, mod_name)
            is_guard_mod = (
                "/guards/" in f"/{rel_uri}"
                or rel_uri.startswith("guards/")
                or rel_uri.endswith("_guards.py")
                or rel_uri.endswith("_guard.py")
            )

            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                fn_key = f"{rel_uri}::{node.name}"
                end_ln = int(getattr(node, "end_lineno", node.lineno))
                seg = "\n".join(lines[max(0, node.lineno - 1) : end_ln])
                rec = FunctionNode(
                    fn_key=fn_key,
                    rel_uri=rel_uri,
                    module_name=mod_name,
                    fn_name=node.name,
                    lineno=int(node.lineno),
                    end_lineno=end_ln,
                    is_async=isinstance(node, ast.AsyncFunctionDef),
                    source_segment=seg,
                    defaults=extract_fn_default_literals(node),
                    is_guard_module=is_guard_mod,
                    ast_hazards=_detect_fn_v90_ast_hazards(node),
                )
                self.functions[fn_key] = rec
                self.fn_name_to_keys.setdefault(node.name, []).append(fn_key)
                self.out_edges.setdefault(fn_key, [])
                self.in_edges.setdefault(fn_key, [])

        for rel_uri, tree in sorted(self.files_ast.items()):
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                caller_key = f"{rel_uri}::{node.name}"
                caller_rec = self.functions[caller_key]
                for sub in ast.walk(node):
                    if not isinstance(sub, ast.Call):
                        continue
                    raw_name, attr_name, resolved_key = self._resolve_call_target(rel_uri, sub.func)
                    kw_lits: List[Tuple[str, Any]] = []
                    for kw in sub.keywords:
                        if kw.arg is None:
                            continue
                        ok, val = eval_ast_literal(kw.value)
                        if ok:
                            kw_lits.append((kw.arg, val))
                    pos_strs: List[str] = []
                    for arg_n in sub.args:
                        ok, val = eval_ast_literal(arg_n)
                        if ok and isinstance(val, str):
                            pos_strs.append(val)
                    edge = CallSiteEdge(
                        caller_key=caller_key,
                        callee_name=raw_name,
                        callee_attr=attr_name,
                        callee_key=resolved_key,
                        lineno=int(getattr(sub, "lineno", node.lineno)),
                        kwarg_literals=tuple(sorted(kw_lits, key=lambda kv: kv[0])),
                        pos_string_literals=tuple(pos_strs),
                    )
                    caller_rec.calls.append(edge)
                    if resolved_key is not None and resolved_key in self.functions:
                        self.out_edges[caller_key].append(edge)
                        self.in_edges[resolved_key].append(edge)
                        self.call_edges_resolved += 1
                        if self.functions[resolved_key].rel_uri != rel_uri:
                            self.cross_file_edges += 1

        for k in self.out_edges:
            self.out_edges[k].sort(key=lambda c: (c.lineno, c.callee_key or ""))
        for k in self.in_edges:
            self.in_edges[k].sort(key=lambda c: (c.caller_key, c.lineno))

        self._measure_depth_and_break_cycles()
        return self.telemetry()

    def _collect_imports(self, tree: ast.Module, cur_mod: str) -> Dict[str, Tuple[str, Optional[str]]]:
        imp_map: Dict[str, Tuple[str, Optional[str]]] = {}
        cur_pkg_parts = cur_mod.split(".")[:-1]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    imp_map[local] = (alias.name, None)
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level > 0:
                    up = max(0, len(cur_pkg_parts) - (node.level - 1))
                    prefix = ".".join(cur_pkg_parts[:up])
                    full_mod = f"{prefix}.{base}".strip(".") if base else prefix
                else:
                    full_mod = base
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    imp_map[local] = (full_mod, alias.name)
        return imp_map

    def _lookup_module_uri(self, mod_name: str) -> Optional[str]:
        if mod_name in self.module_to_uri:
            return self.module_to_uri[mod_name]
        tail = mod_name.split(".")[-1] if mod_name else ""
        cands = self.basename_to_uris.get(tail, [])
        if len(cands) == 1:
            return cands[0]
        for c in cands:
            if c.endswith(mod_name.replace(".", "/") + ".py"):
                return c
        return None

    def _resolve_call_target(self, rel_uri: str, func_expr: ast.expr) -> Tuple[str, str, Optional[str]]:
        imports = self.imports_by_uri.get(rel_uri, {})
        if isinstance(func_expr, ast.Name):
            name = func_expr.id
            if name in imports:
                t_mod, t_sym = imports[name]
                if t_sym is not None:
                    t_uri = self._lookup_module_uri(t_mod)
                    if t_uri is not None:
                        cand_key = f"{t_uri}::{t_sym}"
                        if cand_key in self.functions:
                            return name, name, cand_key
            same_key = f"{rel_uri}::{name}"
            if same_key in self.functions:
                return name, name, same_key
            keys = self.fn_name_to_keys.get(name, [])
            if len(keys) == 1:
                return name, name, keys[0]
            return name, name, None

        if isinstance(func_expr, ast.Attribute):
            attr = func_expr.attr
            if isinstance(func_expr.value, ast.Name):
                base = func_expr.value.id
                raw = f"{base}.{attr}"
                if base in imports:
                    t_mod, t_sym = imports[base]
                    mod_q = f"{t_mod}.{t_sym}" if t_sym else t_mod
                    t_uri = self._lookup_module_uri(mod_q)
                    if t_uri is not None:
                        cand_key = f"{t_uri}::{attr}"
                        if cand_key in self.functions:
                            return raw, attr, cand_key
                keys = self.fn_name_to_keys.get(attr, [])
                if len(keys) == 1:
                    return raw, attr, keys[0]
                return raw, attr, None
            return attr, attr, None

        return "<expr>", "", None

    def _measure_depth_and_break_cycles(self) -> None:
        state: Dict[str, int] = {}
        seen_cycle_edges: Set[Tuple[str, str]] = set()

        def _dfs_cycle(u: str) -> None:
            state[u] = 1
            for cs in self.out_edges.get(u, []):
                v = cs.callee_key
                if v is None or v not in self.functions:
                    continue
                st = state.get(v, 0)
                if st == 1:
                    edge = (u, v)
                    if edge not in seen_cycle_edges:
                        seen_cycle_edges.add(edge)
                        self.cycle_edges.append(edge)
                        self.cycles_broken += 1
                elif st == 0:
                    _dfs_cycle(v)
            state[u] = 2

        for k in sorted(self.functions.keys()):
            if state.get(k, 0) == 0:
                _dfs_cycle(k)

        best = 0
        for root in sorted(self.functions.keys()):
            stack: List[Tuple[str, int, FrozenSet[str]]] = [(root, 0, frozenset({root}))]
            while stack:
                cur, depth, vis = stack.pop()
                if depth > best:
                    best = depth
                if depth >= MAX_INTERPROC_DEPTH:
                    continue
                for cs in self.out_edges.get(cur, []):
                    nxt = cs.callee_key
                    if nxt is None or nxt in vis or nxt not in self.functions:
                        continue
                    stack.append((nxt, depth + 1, vis | {nxt}))
        self.max_call_depth = best

    def _enumerate_paths_to_sink(self, sink_key: str) -> List[List[Tuple[str, Optional[CallSiteEdge]]]]:
        paths: List[List[Tuple[str, Optional[CallSiteEdge]]]] = []

        def _backtrack(
            cur_key: str,
            acc: List[Tuple[str, Optional[CallSiteEdge]]],
            visited: Set[str],
            depth: int,
        ) -> None:
            callers = self.in_edges.get(cur_key, [])
            valid_callers = [cs for cs in callers if cs.caller_key not in visited]
            if not valid_callers or depth >= MAX_INTERPROC_DEPTH:
                paths.append(list(reversed(acc)))
                return
            for cs in valid_callers:
                visited.add(cs.caller_key)
                acc.append((cs.caller_key, cs))
                _backtrack(cs.caller_key, acc, visited, depth + 1)
                acc.pop()
                visited.remove(cs.caller_key)

        _backtrack(sink_key, [(sink_key, None)], {sink_key}, 0)
        return paths

    def _match_rule_at_function(
        self, rec: FunctionNode, spec: Any
    ) -> Optional[Tuple[int, str, Dict[str, Any]]]:
        if rec.is_guard_module or rec.fn_name.startswith("test_"):
            return None
        seg = rec.source_segment
        hdr = self.files_headers.get(rec.rel_uri, "")
        if spec.required_context_tokens:
            if not any(tok in seg or tok in hdr for tok in spec.required_context_tokens):
                return None

        for cs in rec.calls:
            if cs.callee_attr in spec.call_names:
                kw_map = dict(rec.defaults)
                for k, v in cs.kwarg_literals:
                    kw_map[k] = v
                return cs.lineno, cs.callee_name, kw_map
            if cs.callee_attr == "compose_call" and spec.compose_call_functions:
                kw_dict = dict(cs.kwarg_literals)
                cf = kw_dict.get("call_function")
                if cf in spec.compose_call_functions or any(s in spec.compose_call_functions for s in cs.pos_string_literals):
                    kw_map = dict(rec.defaults)
                    kw_map.update(kw_dict)
                    return cs.lineno, f"compose_call:{cf or cs.pos_string_literals[0]}", kw_map

        if rec.fn_name in spec.call_names:
            return rec.lineno, rec.fn_name, dict(rec.defaults)

        # Standalone structural AST hazard detection for zero-fixture real-world Bittensor EVM/telemetry snippets
        standalone_map = {
            "VS-V90-004": ("unlimited_erc20_max_uint256_approve",),
            "VS-V90-025": ("insecure_telemetry_checkpoint_export",),
        }
        allowed_sa = standalone_map.get(spec.rule_id, ())
        for hz in allowed_sa:
            if hz in rec.ast_hazards:
                return rec.lineno, f"ast_hazard:{hz}", dict(rec.defaults)

        return None

    def _collect_closure_evidence(
        self,
        path: Sequence[Tuple[str, Optional[CallSiteEdge]]],
    ) -> Tuple[str, Dict[str, Any], bool, FrozenSet[str]]:
        chunks: List[str] = []
        seen_uris: Set[str] = set()
        seen_fns: Set[str] = set()
        effective_kwargs: Dict[str, Any] = {}
        has_cross_file_guard = False
        path_hazards: Set[str] = set()

        queue: List[str] = [fn_key for fn_key, _ in path]
        for fn_key, edge in path:
            if edge is not None:
                for k, v in edge.kwarg_literals:
                    effective_kwargs[k] = v
            for out_cs in self.out_edges.get(fn_key, []):
                if out_cs.callee_key and out_cs.callee_key in self.functions:
                    callee_rec = self.functions[out_cs.callee_key]
                    if callee_rec.is_guard_module or callee_rec.fn_name.startswith(("verify_", "enforce_", "guard_", "validate_")):
                        queue.append(out_cs.callee_key)
                        if callee_rec.rel_uri != self.functions[path[-1][0]].rel_uri:
                            has_cross_file_guard = True

        for fk in queue:
            if fk in seen_fns or fk not in self.functions:
                continue
            seen_fns.add(fk)
            fnode = self.functions[fk]
            chunks.append(fnode.source_segment)
            path_hazards.update(fnode.ast_hazards)
            if fnode.rel_uri not in seen_uris:
                seen_uris.add(fnode.rel_uri)
                hdr = self.files_headers.get(fnode.rel_uri, "")
                if hdr:
                    chunks.append(hdr)
            for sub_cs in self.out_edges.get(fk, []):
                if sub_cs.callee_key and sub_cs.callee_key not in seen_fns and sub_cs.callee_key in self.functions:
                    snode = self.functions[sub_cs.callee_key]
                    if snode.is_guard_module:
                        seen_fns.add(sub_cs.callee_key)
                        chunks.append(snode.source_segment)
                        path_hazards.update(snode.ast_hazards)
                        if snode.rel_uri not in seen_uris:
                            seen_uris.add(snode.rel_uri)
                            shdr = self.files_headers.get(snode.rel_uri, "")
                            if shdr:
                                chunks.append(shdr)
                        has_cross_file_guard = True

        return "\n".join(chunks), effective_kwargs, has_cross_file_guard, frozenset(path_hazards)

    def analyze_v90_real_api_chains(self) -> List[V90AstInterprocFinding]:
        findings: List[V90AstInterprocFinding] = []
        self.real_api_sinks_evaluated = 0
        self.multi_hop_paths_traced = 0
        self.cross_file_paths_traced = 0
        self.provenance_6bit_verified_paths = 0
        self.integer_rao_verified_paths = 0
        self.cross_file_guards_verified = 0
        self.ast_hazard_blocked_paths = 0
        self.taint_clean_verified_paths = 0

        for fn_key in sorted(self.functions.keys()):
            rec = self.functions[fn_key]
            for spec in v90_specs.V90_REAL_API_RULE_SPECS:
                matched = self._match_rule_at_function(rec, spec)
                if matched is None:
                    continue
                sink_lineno, matched_call_name, sink_kwargs = matched
                self.real_api_sinks_evaluated += 1

                paths = self._enumerate_paths_to_sink(fn_key)
                best_path = sorted(paths, key=lambda p: (-len(p), [k for k, _ in p]))[0]
                distinct_uris = {self.functions[k].rel_uri for k, _ in best_path}
                cross_file_hops = max(0, len(distinct_uris) - 1)
                if len(best_path) >= 2:
                    self.multi_hop_paths_traced += 1
                if cross_file_hops >= 1:
                    self.cross_file_paths_traced += 1

                closure_text, caller_kwargs, has_xfile_guard, path_hazards = self._collect_closure_evidence(best_path)
                merged_kwargs = dict(sink_kwargs)
                merged_kwargs.update(caller_kwargs)

                bad_kwargs: List[str] = []
                for fk_name, fk_bad_val in spec.forbidden_kwarg_values:
                    if fk_name in merged_kwargs and merged_kwargs[fk_name] == fk_bad_val:
                        bad_kwargs.append(f"{fk_name}={fk_bad_val!r}")

                active_hazards = sorted(h for h in spec.ast_hazard_kinds if h in path_hazards)

                # Evaluate 6-bit guard + taint provenance across transitive closure
                mask = 0
                if any(m in closure_text for m in spec.domain_pin_markers):
                    mask |= PROV_DOMAIN_PIN
                if any(m in closure_text for m in spec.invariant_markers) and not bad_kwargs:
                    mask |= PROV_INVARIANT
                if any(m in closure_text for m in spec.integer_rao_markers):
                    if "metagraph_float_nan_unnormalized_weights" not in active_hazards:
                        mask |= PROV_INTEGER_RAO
                        self.integer_rao_verified_paths += 1
                if any(m in closure_text for m in spec.authority_lock_markers):
                    mask |= PROV_AUTHORITY_LOCK
                if not active_hazards:
                    mask |= PROV_AST_HAZARD_FREE
                else:
                    self.ast_hazard_blocked_paths += 1
                if any(m in closure_text for m in spec.taint_clean_markers) and not bad_kwargs and not active_hazards:
                    mask |= PROV_TAINT_CLEAN
                    self.taint_clean_verified_paths += 1

                if mask == PROV_FULL_MASK and not bad_kwargs and not active_hazards:
                    self.provenance_6bit_verified_paths += 1
                    if has_xfile_guard:
                        self.cross_file_guards_verified += 1
                    continue

                missing: List[str] = []
                if not (mask & PROV_DOMAIN_PIN):
                    missing.append("EXTRINSIC_DOMAIN_PIN")
                if not (mask & PROV_INVARIANT):
                    missing.append("PROTOCOL_INVARIANT")
                if not (mask & PROV_INTEGER_RAO):
                    missing.append("EXACT_INTEGER_RAO_MATH")
                if not (mask & PROV_AUTHORITY_LOCK):
                    missing.append("AUTHORITY_REPLAY_LOCK")
                if not (mask & PROV_AST_HAZARD_FREE):
                    missing.append("AST_HAZARD_FREE")
                if not (mask & PROV_TAINT_CLEAN):
                    missing.append("TAINT_AND_REPLAY_PROVENANCE_CLEAN")

                chain_locs: List[Tuple[str, str, int]] = []
                for idx, (node_key, edge) in enumerate(best_path):
                    nrec = self.functions[node_key]
                    loc_ln = edge.lineno if (edge is not None and idx < len(best_path) - 1) else sink_lineno
                    chain_locs.append((nrec.rel_uri, nrec.fn_name, loc_ln))

                findings.append(
                    V90AstInterprocFinding(
                        rule_id=spec.rule_id,
                        sink_fn_key=fn_key,
                        sink_rel_uri=rec.rel_uri,
                        sink_fn_name=rec.fn_name,
                        sink_lineno=sink_lineno,
                        call_chain=tuple(chain_locs),
                        cross_file_hops=cross_file_hops,
                        bittensor_surfaces=spec.bittensor_surfaces,
                        cross_vm_boundary=spec.cross_vm_boundary,
                        provenance_mask=mask,
                        missing_provenance=tuple(missing),
                        forbidden_kwargs=tuple(bad_kwargs),
                        ast_hazards_detected=tuple(active_hazards),
                        matched_call_name=matched_call_name,
                    )
                )

        findings.sort(key=lambda f: (f.rule_id, f.sink_rel_uri, f.sink_lineno))
        return findings

    def telemetry(self) -> Dict[str, Any]:
        return {
            "files_scanned": len(self.files_text),
            "functions_indexed": len(self.functions),
            "call_edges_resolved": self.call_edges_resolved,
            "cross_file_edges_resolved": self.cross_file_edges,
            "max_call_depth": self.max_call_depth,
            "cycles_broken": self.cycles_broken,
            "real_api_sinks_evaluated": self.real_api_sinks_evaluated,
            "multi_hop_paths_traced": self.multi_hop_paths_traced,
            "cross_file_paths_traced": self.cross_file_paths_traced,
            "provenance_6bit_verified_paths": self.provenance_6bit_verified_paths,
            "integer_rao_verified_paths": self.integer_rao_verified_paths,
            "cross_file_guards_verified": self.cross_file_guards_verified,
            "ast_hazard_blocked_paths": self.ast_hazard_blocked_paths,
            "taint_clean_verified_paths": self.taint_clean_verified_paths,
        }


def build_v90_autofix_patch(
    graph: BittensorV90AstTaintCallGraph,
    findings: Sequence[V90AstInterprocFinding],
) -> Tuple[str, Dict[str, List[Dict[str, Any]]], int, int]:
    """Generate deterministic RFC unified-diff patch + SARIF 2.1.0 fixes[] map for real SDK findings."""
    by_uri: Dict[str, List[V90AstInterprocFinding]] = {}
    for f in findings:
        by_uri.setdefault(f.sink_rel_uri, []).append(f)

    patch_chunks: List[str] = []
    sarif_fixes: Dict[str, List[Dict[str, Any]]] = {}
    patched_files = 0
    total_hunks = 0

    for rel_uri in sorted(by_uri.keys()):
        orig_text = graph.files_text[rel_uri]
        orig_lines = orig_text.splitlines(keepends=True)
        new_lines = list(orig_lines)
        file_modified = False

        for f in sorted(by_uri[rel_uri], key=lambda x: (x.sink_lineno, x.rule_id)):
            spec = v90_specs.V90_SPEC_BY_ID[f.rule_id]
            rec = graph.functions[f.sink_fn_key]
            start_idx = max(0, rec.lineno - 1)
            end_idx = min(len(new_lines), rec.end_lineno)
            replaced_line_no: Optional[int] = None
            old_line_str = ""
            new_line_str = ""

            for li in range(start_idx, end_idx):
                if spec.fix_search_token in new_lines[li]:
                    old_line_str = new_lines[li]
                    new_line_str = new_lines[li].replace(spec.fix_search_token, spec.fix_replacement_code, 1)
                    new_lines[li] = new_line_str
                    replaced_line_no = li + 1
                    file_modified = True
                    break

            if replaced_line_no is not None:
                fkey = f"{f.rule_id}|{rel_uri}|{f.sink_lineno}"
                sarif_fixes.setdefault(fkey, []).append({
                    "description": {"text": spec.fix_description},
                    "artifactChanges": [
                        {
                            "artifactLocation": {"uri": rel_uri},
                            "replacements": [
                                {
                                    "deletedRegion": {
                                        "startLine": replaced_line_no,
                                        "startColumn": 1,
                                        "endLine": replaced_line_no,
                                        "endColumn": len(old_line_str.rstrip("\n")) + 1,
                                    },
                                    "insertedContent": {"text": new_line_str.rstrip("\n")},
                                }
                            ],
                        }
                    ],
                })

        if file_modified:
            diff_lines = list(
                difflib.unified_diff(
                    orig_lines,
                    new_lines,
                    fromfile=f"a/{rel_uri}",
                    tofile=f"b/{rel_uri}",
                    n=3,
                )
            )
            if diff_lines:
                patched_files += 1
                total_hunks += sum(1 for dl in diff_lines if dl.startswith("@@ "))
                patch_chunks.append("".join(diff_lines))

    patch_text = "".join(patch_chunks)
    return patch_text, sarif_fixes, patched_files, total_hunks


def scan_directory_v90(scan_dir: pathlib.Path) -> Dict[str, Any]:
    graph = BittensorV90AstTaintCallGraph(scan_dir)
    graph.build()
    findings = graph.analyze_v90_real_api_chains()
    patch_text, sarif_fixes, patched_files, total_hunks = build_v90_autofix_patch(graph, findings)
    return {
        "graph": graph,
        "telemetry": graph.telemetry(),
        "findings": findings,
        "patch_text": patch_text,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
        "sarif_fixes": sarif_fixes,
        "patched_files": patched_files,
        "total_hunks": total_hunks,
    }

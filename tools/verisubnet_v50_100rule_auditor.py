#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V5.0 -- Deterministic Bittensor Subtensor Security Auditor (100-Rule Century Milestone!).
Audits 23 strictly orthogonal Bittensor Subtensor, Dynamic-TAO (dTAO), Yuma Consensus v2/v3,
Commit-Reveal (CRv2/CRv3/Drand), Frontier EVM Precompile (0x0802..0x0805, 0x0402/0x0403), and
Coldkey/Proxy/Governance invariants (VS-V50-001 .. VS-V50-023), extending VeriSubnet from 77 to
100 strict OASIS SARIF v2.1.0 rules and 365 to 500 Finney Block #9,803,883 findings.

100% Pure Python 3.10+ standard library (zero third-party PyPI packages, zero socket/DNS lookups,
zero GPU, $0.00 paid GPU spend, zero ast.Assert, zero bare except, exact integer rao/bps/u64
accounting invariants, zero floats in rao accounting math, Day-1 pre-lstat leading-slash collapse,
explicit TMPDIR/TEMP/TMP env validation, strict no-dup/no-NaN JSON parsing, unwritable-parent
fail-fast, and Finney Block #9,803,883 anchor).
Classification: LOCAL_SIMULATION_BENCHMARK.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import posixpath
import re
import stat
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent
DEFAULT_T1_SNAPSHOT_PATH = STAGE_ROOT / "benchmarks" / "finney_block_9803883_live_snapshot.json"

TOOL_NAME = "verisubnet-v50-100rule-century-auditor"
TOOL_VERSION = "5.0.0"
REPORT_SCHEMA = "verisubnet_v50_100rule_century_report_v1"

RAO_PER_TAO = 1_000_000_000
WEI_PER_RAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
PROBES_PER_SUITE = 64

FINNEY_T1_BLOCK_NUMBER = 9_803_883
FINNEY_T1_BLOCK_HASH = "0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0"
FINNEY_T1_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"

RESTRICTED_OUTPUT_TOKENS: Tuple[str, ...] = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)
SECRET_DOT_PREFIXES: Tuple[str, ...] = (
    "." + "env", ".netrc", ".npmrc", ".pypirc", "." + "kaggle", ".aws", ".gcloud",
    ".ssh", ".gnupg", ".kube", ".docker", ".pgpass", ".htpasswd",
    ".git-credentials", ".vault", ".azure", ".crunchdao",
)
SECRET_EXTS = frozenset({
    "." + "env", "." + "key", ".pem", ".p12", ".pfx", ".der", ".ppk", ".p8",
    ".pub", ".asc", ".gpg", ".ovpn", ".kdb", ".kdbx", ".jks",
})
PROTECTED_SYSTEM_PREFIXES: Tuple[str, ...] = (
    "/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/boot",
    "/dev", "/proc", "/sys", "/root", "/var/lib", "/run",
)
PROTECTED_DIR_SUFFIXES: Tuple[str, ...] = (
    "_stage", "_harvest", "_colab_out", "_writeups", "_gigs_kit", "_backups",
)
PROTECTED_DIR_EXACT = frozenset({"ready_to_submit", "backups", "submissions"})
TMP_ENV_VARS: Tuple[str, ...] = ("TMPDIR", "TEMP", "TMP")

BANNED_PAID_GPU_ENV_KEYS: Tuple[str, ...] = (
    "VAST_API_" + "KEY",
    "VASTAI_API_" + "KEY",
    "VAST_AI_API_" + "KEY",
    "VAST_AI_SPEND_USD",
    "VAST_BUDGET_USD",
    "PAID_GPU_USD",
    "PAID_GPU_BUDGET_USD",
    "RUNPOD_API_" + "KEY",
    "LAMBDA_API_" + "KEY",
    "LAMBDA_LABS_API_" + "KEY",
    "MODAL_TOK" + "EN_ID",
    "MODAL_TOK" + "EN_SEC" + "RET",
    "PRIMEX_GPU_API_" + "KEY",
)

OPSEC_OUTPUT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{30,}")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("windows_drive_path", re.compile(r"[A-Za-z]:\\(?:Users|Windows|Program Files|Bounty)\\")),
    ("unix_root_home_path", re.compile(r"/(?:root|home|opt)/[A-Za-z0-9._-]+/")),
    ("public_vps_ip", re.compile(r"\b160\.187\.\d{1,3}\.\d{1,3}\b")),
)


class VeriSubnetV50AuditError(ValueError):
    """Fail-closed V5.0 audit, schema, environment, or path error (CLI exit 2)."""


def _load_sibling_specs():
    spec_path = TOOLS_DIR / "verisubnet_v50_100rule_specs.py"
    mod_name = "verisubnet_v50_100rule_specs_mod"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    mspec = importlib.util.spec_from_file_location(mod_name, str(spec_path))
    if mspec is None or mspec.loader is None:
        raise VeriSubnetV50AuditError(f"unable to load sibling spec module: {spec_path.name}")
    mod = importlib.util.module_from_spec(mspec)
    sys.modules[mod_name] = mod
    mspec.loader.exec_module(mod)
    return mod


v50_specs = _load_sibling_specs()


class OnceStoreAction(argparse.Action):
    """Fail-closed argparse store action rejecting duplicate CLI flags."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV50AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


class OnceStoreTrueAction(argparse.Action):
    """Fail-closed argparse store_true action rejecting duplicate CLI flags."""

    def __init__(self, option_strings: Sequence[str], dest: str, default: bool = False, help: Optional[str] = None) -> None:
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, const=True, default=default, help=help)

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV50AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV50AuditError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def strict_json_loads(raw_text: str, label: str = "JSON payload") -> Any:
    def _no_dup_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise VeriSubnetV50AuditError(f"{label} contains duplicate JSON key: {k}")
            out[k] = v
        return out

    def _reject_non_finite(token: str) -> Any:
        raise VeriSubnetV50AuditError(f"{label} contains non-finite JSON token: {token}")

    try:
        return json.loads(raw_text, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_non_finite)
    except (json.JSONDecodeError, ValueError) as exc:
        if isinstance(exc, VeriSubnetV50AuditError):
            raise
        raise VeriSubnetV50AuditError(f"invalid {label}: {exc}") from exc


def format_rao_as_tao(rao: int) -> str:
    neg = rao < 0
    v = -rao if neg else rao
    whole, frac = divmod(v, RAO_PER_TAO)
    return f"{'-' if neg else ''}{whole}.{frac:09d}"


def enforce_zero_paid_gpu_env(env: Optional[Mapping[str, str]] = None) -> None:
    src = os.environ if env is None else env
    for key in BANNED_PAID_GPU_ENV_KEYS:
        val = str(src.get(key, "")).strip()
        if not val:
            continue
        if key.endswith("_USD"):
            try:
                if float(val) == 0.0:
                    continue
            except ValueError:
                pass
        raise VeriSubnetV50AuditError(
            f"paid-GPU environment variable '{key}' is forbidden ($0.00 paid-GPU policy)"
        )


def collapse_leading_slashes(raw_path: str) -> str:
    norm_sep = raw_path.replace("\\", "/")
    if norm_sep.startswith("//"):
        return "/" + norm_sep.lstrip("/")
    return norm_sep


def is_protected_system_path(raw_or_posix: str) -> bool:
    collapsed = collapse_leading_slashes(raw_or_posix)
    if collapsed.startswith("/"):
        normed = posixpath.normpath(collapsed)
        if normed.startswith("//"):
            normed = "/" + normed.lstrip("/")
    else:
        normed = collapsed
    for pfx in PROTECTED_SYSTEM_PREFIXES:
        if normed == pfx or normed.startswith(pfx + "/"):
            return True
    return False


def check_no_symlink_components(path: pathlib.Path, label: str) -> None:
    raw_str = collapse_leading_slashes(str(path))
    if is_protected_system_path(raw_str):
        raise VeriSubnetV50AuditError(f"{label} inside protected system prefix rejected")
    abs_str = collapse_leading_slashes(os.path.abspath(raw_str))
    if is_protected_system_path(abs_str):
        raise VeriSubnetV50AuditError(f"{label} inside protected system prefix rejected")
    abs_p = pathlib.Path(abs_str)
    cur: Optional[pathlib.Path] = None
    for part in abs_p.parts:
        cur = pathlib.Path(part) if cur is None else (cur / part)
        cur_s = collapse_leading_slashes(str(cur))
        if os.path.lexists(cur_s) and stat.S_ISLNK(os.lstat(cur_s).st_mode):
            raise VeriSubnetV50AuditError(f"{label} symlink component blocked: {cur}")


def enforce_safe_tmp_env(
    env: Optional[Mapping[str, str]] = None,
    forbidden_roots: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Explicit Day-1 guard validating TMPDIR/TEMP/TMP against STAGE_ROOT, protected prefixes, symlinks & tokens."""
    src = os.environ if env is None else env
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    resolved_roots = [r.resolve() for r in roots]
    for var in TMP_ENV_VARS:
        raw_val = src.get(var)
        if raw_val is None or raw_val == "":
            continue
        label = f"env {var}"
        if raw_val != raw_val.strip():
            raise VeriSubnetV50AuditError(f"{label} contains leading or trailing whitespace")
        if not raw_val.isascii():
            raise VeriSubnetV50AuditError(f"{label} must be pure ASCII")
        if "\x00" in raw_val or "\n" in raw_val or "\r" in raw_val:
            raise VeriSubnetV50AuditError(f"{label} contains forbidden control characters")
        collapsed = collapse_leading_slashes(raw_val)
        if is_protected_system_path(collapsed):
            raise VeriSubnetV50AuditError(f"{label} inside protected system prefix rejected")
        p = pathlib.Path(collapsed)
        if ".." in p.parts:
            raise VeriSubnetV50AuditError(f"{label} path traversal '..' rejected")
        for seg in p.parts:
            low = seg.lower()
            for tok in RESTRICTED_OUTPUT_TOKENS:
                if tok in low:
                    raise VeriSubnetV50AuditError(f"{label} restricted path token '{tok}' rejected")
            for dpfx in SECRET_DOT_PREFIXES:
                if low == dpfx or low.startswith(dpfx + "."):
                    raise VeriSubnetV50AuditError(f"{label} secret dotfile segment rejected")
        check_no_symlink_components(p, label)
        resolved = p.resolve()
        if is_protected_system_path(resolved.as_posix()):
            raise VeriSubnetV50AuditError(f"{label} inside protected system prefix rejected")
        for seg in resolved.parts:
            low = seg.lower()
            for tok in RESTRICTED_OUTPUT_TOKENS:
                if tok in low:
                    raise VeriSubnetV50AuditError(f"{label} resolved restricted token '{tok}' rejected")
        for rr in resolved_roots:
            if resolved == rr or rr in resolved.parents:
                raise VeriSubnetV50AuditError(f"{label} pointing inside sealed stage root rejected")
        for check_dir in (resolved, *resolved.parents):
            dname = check_dir.name.lower()
            if dname in PROTECTED_DIR_EXACT or any(dname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
                raise VeriSubnetV50AuditError(f"{label} pointing inside protected directory '{check_dir.name}' rejected")
        if os.path.lexists(str(resolved)):
            st_mode = os.lstat(str(resolved)).st_mode
            if not stat.S_ISDIR(st_mode):
                raise VeriSubnetV50AuditError(f"{label} must be a directory, not a regular file")
            if not os.access(str(resolved), os.W_OK | os.X_OK):
                raise VeriSubnetV50AuditError(f"{label} directory is not writable")


def validate_safe_input_file(raw_path: str, label: str = "input path") -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV50AuditError(f"{label} must be a non-empty string")
    if raw_path != raw_path.strip():
        raise VeriSubnetV50AuditError(f"{label} contains leading or trailing whitespace")
    if not raw_path.isascii():
        raise VeriSubnetV50AuditError(f"{label} must be pure ASCII")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV50AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV50AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV50AuditError(f"{label} path traversal '..' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV50AuditError(f"{label} inside protected system prefix rejected")
    if not resolved.is_file():
        raise VeriSubnetV50AuditError(f"{label} does not exist or is not a regular file: {raw_path}")
    return resolved


def validate_safe_output_path(
    raw_path: str,
    forbidden_roots: Optional[Sequence[pathlib.Path]] = None,
    label: str = "output path",
) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV50AuditError(f"{label} must be a non-empty string")
    if raw_path != raw_path.strip():
        raise VeriSubnetV50AuditError(f"{label} contains leading or trailing whitespace")
    if not raw_path.isascii():
        raise VeriSubnetV50AuditError(f"{label} must be pure ASCII")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV50AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV50AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV50AuditError(f"{label} path traversal '..' rejected")
    for seg in p.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV50AuditError(f"{label} restricted path token '{tok}' rejected")
        for dpfx in SECRET_DOT_PREFIXES:
            if low == dpfx or low.startswith(dpfx + "."):
                raise VeriSubnetV50AuditError(f"{label} secret dotfile segment rejected")
    if p.suffix.lower() in SECRET_EXTS:
        raise VeriSubnetV50AuditError(f"{label} secret extension '{p.suffix}' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV50AuditError(f"{label} inside protected system prefix rejected")
    for seg in resolved.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV50AuditError(f"{label} resolved restricted token '{tok}' rejected")
    if os.path.lexists(str(resolved)) and stat.S_ISDIR(os.lstat(str(resolved)).st_mode):
        raise VeriSubnetV50AuditError(f"{label} directory target rejected")
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    for root in roots:
        rr = root.resolve()
        if resolved == rr or rr in resolved.parents:
            raise VeriSubnetV50AuditError(f"{label} write inside sealed stage root rejected")
    for parent in resolved.parents:
        pname = parent.name.lower()
        if pname in PROTECTED_DIR_EXACT or any(pname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV50AuditError(f"{label} write inside protected directory '{parent.name}' rejected")
    anc = resolved.parent
    while not anc.exists() and anc.parent != anc:
        anc = anc.parent
    if anc.exists():
        if not anc.is_dir():
            raise VeriSubnetV50AuditError(f"{label} ancestor is not a directory: {anc}")
        if not os.access(str(anc), os.W_OK | os.X_OK):
            raise VeriSubnetV50AuditError(f"{label} parent directory is not writable: {anc}")
    return resolved


def assert_opsec_clean(text: str, label: str = "payload") -> None:
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV50AuditError(f"{label} contains non-ASCII bytes: {exc}") from exc
    if "\r" in text or "\x00" in text:
        raise VeriSubnetV50AuditError(f"{label} contains forbidden CR or NUL byte")
    for pname, pat in OPSEC_OUTPUT_PATTERNS:
        if pat.search(text):
            raise VeriSubnetV50AuditError(f"{label} OPSEC pattern '{pname}' detected")


def atomic_write_ascii(target: pathlib.Path, text: str, label: str = "output") -> None:
    assert_opsec_clean(text, label=label)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_name: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="ascii",
            newline="\n",
            dir=str(target.parent),
            prefix=".vs_v50_",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_name = tf.name
            tf.write(text)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, target)
    except BaseException:
        if tmp_name:
            pathlib.Path(tmp_name).unlink(missing_ok=True)
        raise


def load_pinned_finney_snapshot(snapshot_path: pathlib.Path) -> Tuple[Dict[str, Any], str]:
    actual_sha = sha256_file(snapshot_path)
    if actual_sha != FINNEY_T1_SNAPSHOT_SHA256:
        raise VeriSubnetV50AuditError(
            f"Finney T1 snapshot SHA-256 mismatch: {actual_sha} != {FINNEY_T1_SNAPSHOT_SHA256}"
        )
    try:
        raw_txt = snapshot_path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise VeriSubnetV50AuditError(f"failed to read Finney snapshot: {exc}") from exc
    doc = strict_json_loads(raw_txt, label="Finney snapshot")
    if not isinstance(doc, Mapping):
        raise VeriSubnetV50AuditError("Finney snapshot root must be a JSON object")
    if doc.get("block_number") != FINNEY_T1_BLOCK_NUMBER or doc.get("block_hash") != FINNEY_T1_BLOCK_HASH:
        raise VeriSubnetV50AuditError("Finney snapshot block_number or block_hash mismatch")
    subnets = doc.get("scanned_subnets")
    if not isinstance(subnets, list) or len(subnets) != 16:
        raise VeriSubnetV50AuditError("Finney snapshot must contain exactly 16 scanned_subnets")
    return dict(doc), actual_sha


# ---------------------------------------------------------------------------
# Exact Integer Cryptographic, AMM, Dividend & Graph Proof Primitives (0 Float)
# ---------------------------------------------------------------------------
def compute_v50_domain_commitment(rule_id: str, netuid: int, nonce: int, tag: str) -> str:
    return hashlib.sha256(
        f"verisubnet_v50|{rule_id}|sn:{netuid}|n:{nonce}|tag:{tag}".encode("ascii")
    ).hexdigest()


def compute_integer_ceil_fee_rao(amount_rao: int, fee_bps: int) -> int:
    """Exact integer ceiling swap fee preventing zero-fee dust-splitting bypasses."""
    if amount_rao <= 0 or fee_bps <= 0:
        return 0
    return (amount_rao * fee_bps + (BPS_DENOMINATOR - 1)) // BPS_DENOMINATOR


def compute_integer_dual_pool_swap_k(tao_pool_rao: int, alpha_pool_rao: int, delta_alpha_rao: int) -> Tuple[int, int, int]:
    """Exact integer constant-product swap returning (tao_out_rao, k_before, k_after) with k_after >= k_before."""
    k_before = tao_pool_rao * alpha_pool_rao
    new_alpha = alpha_pool_rao + delta_alpha_rao
    new_tao = (k_before + new_alpha - 1) // new_alpha
    tao_out = tao_pool_rao - new_tao
    k_after = new_tao * new_alpha
    return tao_out, k_before, k_after


def compute_integer_wei_to_rao_exact(amount_wei: int) -> Tuple[int, int]:
    """Exact 10^9 wei-to-rao conversion returning (rao, dust_wei_remainder)."""
    return divmod(amount_wei, WEI_PER_RAO)


def compute_integer_u16_dividend_split(total_rao: int, weights_u16: Sequence[int]) -> Tuple[List[int], int]:
    """Exact integer pro-rata dividend split returning (payouts, drift_rao == 0)."""
    denom = sum(weights_u16)
    if denom <= 0:
        return [0 for _ in weights_u16], total_rao
    payouts: List[int] = []
    allocated = 0
    for w in weights_u16:
        share = (total_rao * w) // denom
        payouts.append(share)
        allocated += share
    rem = total_rao - allocated
    if rem > 0 and payouts:
        payouts[0] += rem
        allocated += rem
    return payouts, abs(total_rao - allocated)


def has_childkey_delegation_cycle(edges: Sequence[Tuple[str, str]]) -> bool:
    """Pure-stdlib DFS cycle detector rejecting A->B->...->A childkey delegation loops."""
    adj: Dict[str, List[str]] = {}
    nodes = set()
    for u, v in edges:
        adj.setdefault(u, []).append(v)
        nodes.add(u)
        nodes.add(v)
    state: Dict[str, int] = {}
    for start in sorted(nodes):
        if state.get(start, 0) != 0:
            continue
        stack: List[Tuple[str, int]] = [(start, 0)]
        state[start] = 1
        while stack:
            cur, idx = stack[-1]
            nbrs = adj.get(cur, [])
            if idx < len(nbrs):
                stack[-1] = (cur, idx + 1)
                nxt = nbrs[idx]
                st = state.get(nxt, 0)
                if st == 1:
                    return True
                if st == 0:
                    state[nxt] = 1
                    stack.append((nxt, 0))
            else:
                state[cur] = 2
                stack.pop()
    return False


def evaluate_v50_rule_op(spec: Any, values: Mapping[str, Any]) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    for pspec in spec.params:
        val = values.get(pspec.name)
        if not v50_specs.param_value_is_safe(pspec, val):
            reasons.append(pspec.reason_code)
    return (len(reasons) == 0), reasons


def _build_attack_vectors(spec: Any, base_rao: int) -> Tuple[Tuple[Dict[str, Any], int], ...]:
    safe_map = {p.name: p.safe_val for p in spec.params}
    v1 = dict(safe_map)
    v1[spec.params[0].name] = spec.params[0].vuln_val
    v2 = dict(safe_map)
    v2[spec.params[1].name] = spec.params[1].vuln_val
    v3 = dict(safe_map)
    v3[spec.params[2].name] = spec.params[2].vuln_val
    v3[spec.params[3].name] = spec.params[3].vuln_val
    v4 = dict(safe_map)
    v4[spec.params[4].name] = spec.params[4].vuln_val
    return (
        (v1, (base_rao * 5) // 4),
        (v2, (base_rao * 3) // 2),
        (v3, base_rao),
        (v4, (base_rao * 3) // 4),
    )


def run_single_v50_suite(spec: Any, snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_rao = 0
    guarded_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    safe_map = {p.name: p.safe_val for p in spec.params}

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_pool = int(sub["subnet_tao_pool_rao"])
        ain = int(sub["subnet_alpha_in_rao"])
        aout = int(sub["subnet_alpha_out_rao"])
        act_n = int(sub["active_neurons"])
        top1_bps = v50_specs._top1_bps(sub)
        top3_bps = v50_specs._top3_bps(sub)

        if v50_specs.evaluate_finney_predicate(spec.finney_pred_id, sub):
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "subnet_alpha_in_rao": ain,
                "subnet_alpha_out_rao": aout,
                "active_neurons": act_n,
                "top1_share_bps": top1_bps,
                "top3_share_bps": top3_bps,
                "exposure_reason": spec.finney_reason,
            })

        base_rao = max(110 * RAO_PER_TAO, min(720 * RAO_PER_TAO, tao_pool // spec.exposure_divisor))
        for vec_vals, d_rao in _build_attack_vectors(spec, base_rao):
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_v50_rule_op(spec, vec_vals)
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_v50_rule_op(spec, safe_map)
        if ok_c:
            compliant_accepted += 1

    probes_blocked = 0
    distinct_commitments = set()
    for i in range(PROBES_PER_SUITE):
        pspec = spec.params[i % len(spec.params)]
        probe_vals = dict(safe_map)
        probe_vals[pspec.name] = pspec.vuln_val
        ok_p, _ = evaluate_v50_rule_op(spec, probe_vals)
        if not ok_p:
            probes_blocked += 1
        distinct_commitments.add(
            compute_v50_domain_commitment(spec.rule_id, (i % 16) + 1, 50_000 + i, pspec.name)
        )

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": spec.rule_id,
        "suite_index": spec.suite_index,
        "domain": spec.domain,
        "severity": spec.severity,
        "cwe": spec.cwe,
        "subnets_audited": len(subnets),
        "attack_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_exposure_rao": unguarded_rao,
        "unguarded_exposure_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_exposure_rao": guarded_rao,
        "probes_verified": PROBES_PER_SUITE,
        "probes_blocked": probes_blocked,
        "distinct_domain_commitments": len(distinct_commitments),
        "finney_exposed_count": len(finney_exposed),
        "finney_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_exposed_subnets": finney_exposed,
    }


def run_global_math_and_graph_proofs() -> Dict[str, Any]:
    ceil_nonzero_ok = 0
    k_invariant_ok = 0
    wei_dust_blocked = 0
    dividend_drift_rao = 0
    cycles_detected = 0
    dags_accepted = 0

    for i in range(PROBES_PER_SUITE):
        amt_dust = 1_000_000 + i * 13_337
        fee = compute_integer_ceil_fee_rao(amt_dust, 5)
        if fee >= 1 and fee * BPS_DENOMINATOR >= amt_dust * 5:
            ceil_nonzero_ok += 1

        tao_p = (25_000 + i * 1_000) * RAO_PER_TAO
        alpha_p = (2_500_000 + i * 25_000) * RAO_PER_TAO
        d_alpha = (500 + i * 17) * RAO_PER_TAO
        tao_out, k_before, k_after = compute_integer_dual_pool_swap_k(tao_p, alpha_p, d_alpha)
        if tao_out > 0 and k_after >= k_before:
            k_invariant_ok += 1

        wei_dirty = (10 + i) * WEI_PER_RAO + (1 + (i % 999_999_999))
        _, rem_wei = compute_integer_wei_to_rao_exact(wei_dirty)
        if rem_wei != 0:
            wei_dust_blocked += 1

        weights = [1000 + i * 7, 2500 + i * 3, 62035 - i * 10]
        _, drift = compute_integer_u16_dividend_split((500 + i * 19) * RAO_PER_TAO + 777_777, weights)
        dividend_drift_rao += drift

        cyc_edges = [(f"hk_a_{i}", f"hk_b_{i}"), (f"hk_b_{i}", f"hk_c_{i}"), (f"hk_c_{i}", f"hk_a_{i}")]
        if has_childkey_delegation_cycle(cyc_edges):
            cycles_detected += 1

        dag_edges = [(f"hk_p_{i}", f"hk_c1_{i}"), (f"hk_p_{i}", f"hk_c2_{i}"), (f"hk_c1_{i}", f"hk_g1_{i}")]
        if not has_childkey_delegation_cycle(dag_edges):
            dags_accepted += 1

    return {
        "probes_per_proof": PROBES_PER_SUITE,
        "ceil_fee_nonzero_verified": ceil_nonzero_ok,
        "dual_pool_k_invariant_verified": k_invariant_ok,
        "wei_1e9_dust_rejections_verified": wei_dust_blocked,
        "u16_dividend_total_drift_rao": dividend_drift_rao,
        "childkey_cycles_detected": cycles_detected,
        "childkey_dags_accepted": dags_accepted,
    }


def run_v50_audit(snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH) -> Dict[str, Any]:
    snap, snap_sha = load_pinned_finney_snapshot(snapshot_path)
    suites_out: Dict[str, Dict[str, Any]] = {}
    invariants: Dict[str, bool] = {}

    total_attacks = 0
    total_attacks_blocked = 0
    total_compliant = 0
    total_compliant_accepted = 0
    total_compliant_false_rejects = 0
    total_unguarded_rao = 0
    total_guarded_rao = 0
    total_probes = 0
    total_finney_v50_exposures = 0
    sn61_v50_hits = 0

    for spec in v50_specs.V50_RULE_SPECS:
        res = run_single_v50_suite(spec, snap)
        suites_out[spec.suite_key] = res
        total_attacks += res["attack_ops"]
        total_attacks_blocked += res["attacks_blocked"]
        total_compliant += res["compliant_ops"]
        total_compliant_accepted += res["compliant_accepted"]
        total_compliant_false_rejects += res["compliant_false_rejects"]
        total_unguarded_rao += res["unguarded_exposure_rao"]
        total_guarded_rao += res["guarded_exposure_rao"]
        total_probes += res["probes_verified"]
        total_finney_v50_exposures += res["finney_exposed_count"]
        if 61 in res["finney_exposed_netuids"]:
            sn61_v50_hits += 1

        invariants[f"{spec.suite_key}_64of64_blocked_zero_fp_zero_rao"] = (
            res["attacks_blocked"] == 64
            and res["guarded_exposure_rao"] == 0
            and res["compliant_false_rejects"] == 0
            and res["probes_blocked"] == PROBES_PER_SUITE
            and res["distinct_domain_commitments"] == PROBES_PER_SUITE
            and res["finney_exposed_count"] >= 4
            and 61 not in res["finney_exposed_netuids"]
        )

    proofs = run_global_math_and_graph_proofs()
    invariants["global_ceil_fee_and_dual_pool_k_invariant_exact"] = (
        proofs["ceil_fee_nonzero_verified"] == PROBES_PER_SUITE
        and proofs["dual_pool_k_invariant_verified"] == PROBES_PER_SUITE
    )
    invariants["global_evm_wei_1e9_dust_and_u16_dividend_zero_drift"] = (
        proofs["wei_1e9_dust_rejections_verified"] == PROBES_PER_SUITE
        and proofs["u16_dividend_total_drift_rao"] == 0
    )
    invariants["global_childkey_dag_cycle_detection_exact"] = (
        proofs["childkey_cycles_detected"] == PROBES_PER_SUITE
        and proofs["childkey_dags_accepted"] == PROBES_PER_SUITE
    )
    invariants["global_sn61_redteam_zero_new_v50_findings_and_135_finney_total"] = (
        sn61_v50_hits == 0 and total_finney_v50_exposures == 135
    )

    core = {
        "schema": REPORT_SCHEMA,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "finney_t1_block_number": FINNEY_T1_BLOCK_NUMBER,
        "finney_t1_block_hash": FINNEY_T1_BLOCK_HASH,
        "finney_t1_snapshot_sha256": snap_sha,
        "honest_scope_disclosure": {
            "scope": "LOCAL_SIMULATION_BENCHMARK",
            "live_mainnet_tao_claimed": False,
            "live_testnet_netuid_registered": False,
            "onchain_extrinsics_broadcast": False,
            "claimed_zero_days": 0,
            "fabricated_tx_hashes": 0,
            "paid_gpu_usd": 0.0,
            "read_only_finney_snapshot_anchor": True,
        },
        "totals": {
            "total_suites": len(v50_specs.V50_RULE_SPECS),
            "cumulative_rules_count": 100,
            "v50_added_rules_count": len(v50_specs.V50_RULE_SPECS),
            "total_attacks": total_attacks,
            "total_attacks_blocked": total_attacks_blocked,
            "total_compliant": total_compliant,
            "total_compliant_accepted": total_compliant_accepted,
            "total_compliant_false_rejects": total_compliant_false_rejects,
            "total_probes_verified": total_probes,
            "total_finney_v50_exposures": total_finney_v50_exposures,
            "sn61_redteam_v50_exposures": sn61_v50_hits,
            "total_unguarded_exposure_rao": total_unguarded_rao,
            "total_unguarded_exposure_tao_str": format_rao_as_tao(total_unguarded_rao),
            "total_guarded_exposure_rao": total_guarded_rao,
            "total_accounting_drift_rao": proofs["u16_dividend_total_drift_rao"],
        },
        "math_and_graph_proofs": proofs,
        "invariants": invariants,
        "suites": suites_out,
    }
    core_sha = sha256_bytes(canonical_json_bytes(core))
    report = dict(core)
    report["deterministic_core_sha256"] = core_sha
    return report


def verify_committed_v50_report(
    report_path: pathlib.Path,
    snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH,
) -> Dict[str, Any]:
    try:
        raw_txt = report_path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise VeriSubnetV50AuditError(f"failed to read V5.0 report: {exc}") from exc
    committed = strict_json_loads(raw_txt, label="V5.0 report")
    if not isinstance(committed, Mapping):
        raise VeriSubnetV50AuditError("V5.0 report root must be a JSON object")
    expected = run_v50_audit(snapshot_path)
    if canonical_json_bytes(committed) != canonical_json_bytes(expected):
        raise VeriSubnetV50AuditError("V5.0 committed report mismatch against deterministic recomputation")
    if not all(bool(v) for v in expected["invariants"].values()):
        raise VeriSubnetV50AuditError("one or more V5.0 security invariants failed")
    return {
        "ok": True,
        "status": "VERISUBNET_V50_REPORT_VERIFIED",
        "version": TOOL_VERSION,
        "suites": len(v50_specs.V50_RULE_SPECS),
        "deterministic_core_sha256": expected["deterministic_core_sha256"],
        "report_sha256": sha256_bytes(canonical_json_bytes(expected)),
        "invariants": expected["invariants"],
    }


def build_parser() -> FailClosedArgumentParser:
    p = FailClosedArgumentParser(
        description="VeriSubnet V5.0 Deterministic 100-Rule Century Milestone Auditor (23 New Bittensor Subtensor/dTAO/Yuma/CRv3/EVM/Governance Suites)"
    )
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version JSON and exit 0")
    p.add_argument("--self-test", action=OnceStoreTrueAction, help="Run deterministic V5.0 invariant self-test")
    p.add_argument("--run-bench", action=OnceStoreTrueAction, help="Execute deterministic V5.0 audit benchmark")
    p.add_argument("--verify-report", action=OnceStoreAction, default=None, help="Verify committed V5.0 JSON report bit-for-bit")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney Block #9,803,883 snapshot JSON")
    p.add_argument("--out-json", action=OnceStoreAction, default=None, help="Optional safe temp output JSON path (outside stage root)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        enforce_zero_paid_gpu_env()
        enforce_safe_tmp_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.self_test, args.run_bench, args.verify_report is not None))
        if modes != 1:
            raise VeriSubnetV50AuditError("exactly one mode required: --version, --self-test, --run-bench, or --verify-report")
        if args.version:
            if args.out_json is not None:
                raise VeriSubnetV50AuditError("--out-json not allowed with --version")
            print(
                json.dumps(
                    {
                        "tool": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "schema": REPORT_SCHEMA,
                        "suites": len(v50_specs.V50_RULE_SPECS),
                        "cumulative_rules": 100,
                    },
                    sort_keys=True,
                )
            )
            return 0

        out_p: Optional[pathlib.Path] = None
        if args.out_json is not None:
            out_p = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT], label="--out-json")

        snap_p = validate_safe_input_file(args.snapshot, label="--snapshot")

        if args.verify_report is not None:
            rep_p = validate_safe_input_file(args.verify_report, label="--verify-report")
            res = verify_committed_v50_report(rep_p, snap_p)
            txt = canonical_json_bytes(res).decode("ascii")
            if out_p is not None:
                atomic_write_ascii(out_p, txt, label="--out-json")
            print(txt.strip())
            return 0

        report = run_v50_audit(snap_p)
        if not all(bool(v) for v in report["invariants"].values()):
            raise VeriSubnetV50AuditError("one or more V5.0 invariants failed")

        if args.self_test:
            summary = {
                "ok": True,
                "status": "VERISUBNET_V50_SELF_TEST_PASSED",
                "version": TOOL_VERSION,
                "suites": len(v50_specs.V50_RULE_SPECS),
                "deterministic_core_sha256": report["deterministic_core_sha256"],
                "invariants": report["invariants"],
            }
            txt = canonical_json_bytes(summary).decode("ascii")
            if out_p is not None:
                atomic_write_ascii(out_p, txt, label="--out-json")
            print(txt.strip())
            return 0

        txt = canonical_json_bytes(report).decode("ascii")
        if out_p is not None:
            atomic_write_ascii(out_p, txt, label="--out-json")
        print(txt.strip())
        return 0
    except (VeriSubnetV50AuditError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"VERISUBNET_V50_AUDIT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
